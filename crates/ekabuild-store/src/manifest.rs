//! Path manifests (`ekm.v1`, `docs/m4-design.md` §2.3, §5.3) from the
//! store: [`Store::path_manifest`], the tree walk ([`tree_of`]), every
//! object of a tree ([`object_keys`]), and NAR rendering from a manifest's
//! own tree ([`render_manifest`]), and the `(root → narHash)` cache
//! ([`RootHashCache`], `research/eval-store-load.md` §4.1, §6 #6).
//!
//! The walk is over an [`ObjectStore`] alone, so a tool can use it over an
//! in-memory index (`ekabuild push`); [`Store::path_manifest`] adds the
//! statement from the DB.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{self, BufWriter, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use ekabuild_core::{Hash, HashAlgo, StoreDir, StorePath};
use ekabuild_db::{Db, PathState};
use ekabuild_nar::{NarHasher, NarWriter};
use ekacas::chunking::is_chunked;
use ekacas::{
    BlobDigest, BlobIndex, BlobVerifier, Directory, DirectoryDigest, Layout, Node, PathManifest,
    Statement, Tree,
};

use crate::error::{NarDigest, StoreError};
use crate::objects::{ObjectKey, ObjectKind, ObjectStore};
use crate::store::{Store, node_from_root};

/// The directories and blob indexes of the tree under `root`, read
/// (verified) from `objects`. Each directory and blob index is read once.
pub fn tree_of(objects: &ObjectStore, root: &Node) -> Result<Tree, StoreError> {
    let mut dirs: Vec<Directory> = Vec::new();
    let mut seen: HashSet<DirectoryDigest> = HashSet::new();
    let mut blobs: HashMap<BlobDigest, BlobIndex> = HashMap::new();
    let mut stack: Vec<Node> = vec![root.clone()];
    while let Some(node) = stack.pop() {
        match node {
            Node::Symlink { .. } => {}
            Node::File { digest, size, .. } => {
                if is_chunked(size) && !blobs.contains_key(&digest) {
                    let index = objects.get_blob_index(digest)?;
                    if index.total_size() != size {
                        return Err(StoreError::Other(format!(
                            "blob index {digest} is {} bytes, the tree says {size}",
                            index.total_size()
                        )));
                    }
                    blobs.insert(digest, index);
                }
            }
            Node::Directory { digest, size } => {
                if !seen.insert(digest) {
                    continue;
                }
                let dir = objects.get_directory(digest)?;
                if dir.size() != size {
                    return Err(StoreError::Other(format!(
                        "directory {digest}: node says size {size}, object has {}",
                        dir.size()
                    )));
                }
                stack.extend(dir.iter().map(|(_, n)| n.clone()));
                dirs.push(dir);
            }
        }
    }
    Tree::new(root, dirs, blobs).map_err(|e| StoreError::Other(format!("tree: {e}")))
}

/// Every object the tree under `root` consists of: its directories, its
/// blob indexes, and the chunks of its files (a file of at most
/// `CHUNK_THRESHOLD` bytes is one chunk under its blob digest). Sorted and
/// unique. `tree` must be `root`'s ([`tree_of`], or a manifest's).
pub fn object_keys(tree: &Tree, root: &Node) -> Result<Vec<ObjectKey>, StoreError> {
    let dirs: HashMap<DirectoryDigest, &Directory> =
        tree.directories().iter().map(|d| (d.digest(), d)).collect();
    let mut out: BTreeSet<ObjectKey> = BTreeSet::new();
    let mut stack: Vec<&Node> = vec![root];
    while let Some(node) = stack.pop() {
        match node {
            Node::Symlink { .. } => {}
            Node::File { digest, size, .. } => {
                if !is_chunked(*size) {
                    out.insert(ObjectKey {
                        kind: ObjectKind::Chunk,
                        digest: digest.digest(),
                    });
                    continue;
                }
                let key = ObjectKey {
                    kind: ObjectKind::BlobIndex,
                    digest: digest.digest(),
                };
                if !out.insert(key) {
                    continue;
                }
                let index = tree.blob_indexes().get(digest).ok_or_else(|| {
                    StoreError::Other(format!("tree has no blob index for {digest}"))
                })?;
                out.extend(index.chunks().iter().map(|c| ObjectKey {
                    kind: ObjectKind::Chunk,
                    digest: c.digest.digest(),
                }));
            }
            Node::Directory { digest, .. } => {
                let key = ObjectKey {
                    kind: ObjectKind::Directory,
                    digest: digest.digest(),
                };
                if !out.insert(key) {
                    continue;
                }
                let dir = dirs
                    .get(digest)
                    .ok_or_else(|| StoreError::Other(format!("tree has no directory {digest}")))?;
                stack.extend(dir.iter().map(|(_, n)| n));
            }
        }
    }
    Ok(out.into_iter().collect())
}

/// Writes the NAR of `m` into `out`, taking directories and blob indexes
/// from the manifest's (authenticated) tree and chunks from `objects`.
/// Every chunk is verified by its read, and every chunked file against its
/// blob digest; the caller compares the NAR's hash with the statement.
pub fn render_manifest<W: Write>(
    objects: &ObjectStore,
    m: &PathManifest,
    out: W,
) -> Result<W, StoreError> {
    let dirs: HashMap<DirectoryDigest, &Directory> = m
        .tree
        .directories()
        .iter()
        .map(|d| (d.digest(), d))
        .collect();
    let mut w = NarWriter::new(out)?;
    emit(
        objects,
        &dirs,
        m.tree.blob_indexes(),
        &mut w,
        &m.statement.root,
    )?;
    Ok(w.finish()?)
}

fn emit<W: Write>(
    objects: &ObjectStore,
    dirs: &HashMap<DirectoryDigest, &Directory>,
    blobs: &std::collections::BTreeMap<BlobDigest, BlobIndex>,
    w: &mut NarWriter<W>,
    node: &Node,
) -> Result<(), StoreError> {
    match node {
        Node::Symlink { target } => w.symlink(target.as_bytes())?,
        Node::File {
            digest,
            size,
            executable,
        } => {
            w.file(*executable, *size)?;
            let render = |e: io::Error| StoreError::io("render", digest.to_string())(e);
            if !is_chunked(*size) {
                let data = objects.get(digest.digest(), ObjectKind::Chunk)?;
                if data.len() as u64 != *size {
                    return Err(StoreError::Other(format!(
                        "file {digest}: node says {size} bytes, chunk has {}",
                        data.len()
                    )));
                }
                w.write_all(&data).map_err(render)?;
            } else {
                let index = blobs.get(digest).ok_or_else(|| {
                    StoreError::Other(format!("manifest has no blob index for {digest}"))
                })?;
                let mut v = BlobVerifier::new(*digest, Some(*size));
                for c in index.chunks() {
                    let data = objects.get(c.digest.digest(), ObjectKind::Chunk)?;
                    if data.len() != c.len as usize {
                        return Err(StoreError::Other(format!(
                            "chunk {} is {} bytes, blob index says {}",
                            c.digest,
                            data.len(),
                            c.len
                        )));
                    }
                    v.update(&data);
                    w.write_all(&data).map_err(render)?;
                }
                v.finish()
                    .map_err(|e| StoreError::Other(format!("file {digest}: {e}")))?;
            }
        }
        Node::Directory { digest, .. } => {
            let dir = dirs
                .get(digest)
                .ok_or_else(|| StoreError::Other(format!("manifest has no directory {digest}")))?;
            w.directory()?;
            for (name, child) in dir.iter() {
                w.entry(name.as_bytes())?;
                emit(objects, dirs, blobs, w, child)?;
            }
            w.end_directory()?;
        }
    }
    Ok(())
}

/// `sig` as an [`ekacas::Signature`], if it is in the canonical form a
/// manifest requires (`FORMATS.md` §3.2).
fn canonical_sig(text: &str) -> Option<ekacas::Signature> {
    let s = ekacas::Signature::parse(text).ok()?;
    (s.to_string() == text).then_some(s)
}

impl Store {
    /// The manifest of the valid path `path` (`docs/m4-design.md` §5.3):
    /// its statement from the DB (with `store_dir` for the full paths), its
    /// stock signatures (those in canonical form; a manifest cannot carry
    /// others), its `CASSig`s ([`path_cas_sigs`](Self::path_cas_sigs)) and
    /// its tree from the CAS ([`tree_of`]). The layout is empty: a
    /// publisher fills it with its own pack locations.
    pub fn path_manifest(
        &self,
        store_dir: &StoreDir,
        path: &StorePath,
    ) -> Result<PathManifest, StoreError> {
        path_manifest_in(self.db(), self.objects(), store_dir, path)
    }

    /// The `CASSig`s recorded for the registered path `path` (empty if
    /// none, or if it is not registered).
    pub fn path_cas_sigs(
        &self,
        path: &StorePath,
    ) -> Result<BTreeSet<ekacas::Signature>, StoreError> {
        path_cas_sigs_in(self.db(), path)
    }
}

/// [`Store::path_manifest`] over any store's DB and objects (e.g. a
/// [`ReadOnlyStore`](crate::ReadOnlyStore)).
pub fn path_manifest_in(
    db: &Db,
    objects: &ObjectStore,
    store_dir: &StoreDir,
    path: &StorePath,
) -> Result<PathManifest, StoreError> {
    let rec = db
        .path_info(path)?
        .ok_or_else(|| StoreError::NotRegistered(path.to_string()))?;
    if rec.state != PathState::Materialised {
        return Err(StoreError::Other(format!("path '{path}' is not valid")));
    }
    let root = node_from_root(
        rec.root
            .as_ref()
            .ok_or_else(|| StoreError::NoContent(path.to_string()))?,
    )?;
    let info = &rec.info.info;
    let nar_hash: [u8; 32] =
        info.nar_hash.digest().try_into().map_err(|_| {
            StoreError::Other(format!("narHash of '{path}' is not a SHA-256 digest"))
        })?;
    let statement = Statement {
        store_path: store_dir.display(path),
        nar_hash,
        nar_size: info.nar_size,
        references: info
            .references
            .iter()
            .map(|r| store_dir.display(r))
            .collect(),
        deriver: info.deriver.as_ref().map(|d| store_dir.display(d)),
        ca: info.ca.as_ref().map(|c| c.to_string()),
        root: root.clone(),
    };
    let sigs = info
        .sigs
        .iter()
        .filter_map(|s| canonical_sig(&s.to_string()))
        .collect();
    let m = PathManifest {
        statement,
        sigs,
        cas_sigs: path_cas_sigs_in(db, path)?,
        tree: tree_of(objects, &root)?,
        layout: Layout::new(),
    };
    m.validate()
        .map_err(|e| StoreError::Other(format!("manifest of '{path}': {e}")))?;
    Ok(m)
}

/// [`Store::path_cas_sigs`] over any store's DB.
pub fn path_cas_sigs_in(
    db: &Db,
    path: &StorePath,
) -> Result<BTreeSet<ekacas::Signature>, StoreError> {
    let texts: Vec<String> = db.read(|r| {
        let mut stmt = r.conn().prepare_cached(
            "select s.sig from path_cas_sigs s join paths p on p.id = s.path_id \
             where p.base_name = ?1",
        )?;
        let rows = stmt.query_map([path.base_name()], |row| row.get::<_, String>(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    })?;
    texts
        .iter()
        .map(|t| {
            ekacas::Signature::parse(t)
                .map_err(|e| StoreError::Other(format!("bad CASSig '{t}' in DB: {e}")))
        })
        .collect()
}

impl Store {
    /// Adds `sigs` to the `CASSig`s of the registered path `path` (merged
    /// with those already recorded). Fails if it is not registered.
    pub fn add_path_cas_sigs(
        &self,
        path: &StorePath,
        sigs: &BTreeSet<ekacas::Signature>,
    ) -> Result<(), StoreError> {
        let p = path.clone();
        let texts: Vec<String> = sigs.iter().map(|s| s.to_string()).collect();
        let found = self
            .db()
            .write(ekabuild_db::Durability::Relaxed, move |t| {
                let Some(id) = t.path_id(&p)? else {
                    return Ok(false);
                };
                insert_cas_sigs(t.conn(), id, &texts)?;
                Ok(true)
            })?;
        if !found {
            return Err(StoreError::NotRegistered(path.to_string()));
        }
        Ok(())
    }
}

/// Inserts `CASSig` texts for path row `id` (duplicates ignored).
pub(crate) fn insert_cas_sigs(
    conn: &rusqlite::Connection,
    id: i64,
    sigs: &[String],
) -> Result<(), ekabuild_db::DbError> {
    let mut stmt =
        conn.prepare_cached("insert or ignore into path_cas_sigs (path_id, sig) values (?1, ?2)")?;
    for s in sigs {
        stmt.execute(rusqlite::params![id, s])?;
    }
    Ok(())
}

/// How a tree is hashed, for [`RootHashCache`]: the content-address
/// methods whose hash is a function of the tree alone (`nar` and `git`;
/// `flat`/`text` hash one file, which is cheap).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RootHashKind {
    /// The hash of the NAR serialisation (`nix:src/libutil/archive.cc`).
    /// `Nar(Sha256)` is the narHash, and is kept with the narSize.
    Nar(HashAlgo),
    /// The Git object hash of the tree (`nix:src/libutil/git.cc`,
    /// `git::dumpHash`).
    Git(HashAlgo),
}

/// The smallest NAR worth a cache entry: below this, re-rendering costs
/// about as much as a lookup, and an evaluation's thousands of `.drv`
/// files would only push the large trees out.
pub const ROOT_HASH_MIN_NAR: u64 = 256 * 1024;

/// Entries kept (first in, first out). An entry is a [`Node`] and a hash,
/// about 200 bytes: the cache stays under ~2 MiB.
pub const ROOT_HASH_CAPACITY: usize = 8192;

#[derive(Debug, Clone)]
struct RootHash {
    hash: Hash,
    /// The NAR size, for [`RootHashKind::Nar`] entries.
    nar_size: Option<u64>,
}

#[derive(Debug, Default)]
struct RootHashInner {
    map: HashMap<(Node, RootHashKind), RootHash>,
    order: VecDeque<(Node, RootHashKind)>,
}

/// The `(root → narHash)` cache (`research/eval-store-load.md` §4.1,
/// `docs/m7-design.md` §7 item 3): hashes of trees in the CAS, keyed by
/// their root [`Node`] and the hashing method.
///
/// **Soundness.** A root is the BLAKE3 Merkle root of a tree, and every
/// hash cached here is a pure function of that tree, so an entry never
/// goes stale (not even when the tree's objects are collected: whoever
/// uses a hit for a path must still check the objects are present).
/// Entries are only ever made from hashes this process computed over
/// content it verified itself (an ingest, a render from the CAS, the
/// daemon's own Git hash). A root or hash sent by a client is never
/// inserted.
///
/// Kept in memory, bounded ([`ROOT_HASH_CAPACITY`]), and only for trees
/// whose NAR is at least [`ROOT_HASH_MIN_NAR`] bytes: other entries are
/// accepted only for roots that already have a `Nar(Sha256)` one, or are a
/// file of at least that size.
#[derive(Debug, Default)]
pub struct RootHashCache {
    inner: parking_lot::Mutex<RootHashInner>,
    hits: AtomicU64,
    misses: AtomicU64,
}

/// [`RootHashCache`] counters, since the store was opened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RootHashStats {
    /// Lookups answered from the cache.
    pub hits: u64,
    /// Lookups that were not.
    pub misses: u64,
    /// Entries now held.
    pub entries: usize,
}

impl RootHashCache {
    fn get(&self, root: &Node, kind: RootHashKind) -> Option<RootHash> {
        let hit = self.inner.lock().map.get(&(root.clone(), kind)).cloned();
        let counter = if hit.is_some() {
            &self.hits
        } else {
            &self.misses
        };
        counter.fetch_add(1, Ordering::Relaxed);
        hit
    }

    fn insert(&self, root: &Node, kind: RootHashKind, value: RootHash) {
        let key = (root.clone(), kind);
        let mut inner = self.inner.lock();
        let big = match (kind, value.nar_size) {
            (RootHashKind::Nar(_), Some(n)) => n >= ROOT_HASH_MIN_NAR,
            _ => {
                matches!(root, Node::File { size, .. } if *size >= ROOT_HASH_MIN_NAR)
                    || inner
                        .map
                        .contains_key(&(root.clone(), RootHashKind::Nar(HashAlgo::Sha256)))
            }
        };
        if !big {
            return;
        }
        if inner.map.insert(key.clone(), value).is_none() {
            inner.order.push_back(key);
            while inner.order.len() > ROOT_HASH_CAPACITY {
                if let Some(old) = inner.order.pop_front() {
                    inner.map.remove(&old);
                }
            }
        }
    }

    /// The counters.
    pub fn stats(&self) -> RootHashStats {
        RootHashStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            entries: self.inner.lock().map.len(),
        }
    }
}

impl Store {
    /// The cached hash of the tree `root` under `kind`, if any
    /// ([`RootHashCache`]).
    pub fn cached_root_hash(&self, root: &Node, kind: RootHashKind) -> Option<Hash> {
        self.root_hashes().get(root, kind).map(|v| v.hash)
    }

    /// Records `hash` as the hash of the tree `root` under `kind`.
    ///
    /// The caller must have computed `hash` itself from the verified
    /// content of `root` (a walk over the CAS, or an ingest); never pass a
    /// hash a client claimed. NAR hashes go through
    /// [`note_root_nar`](Self::note_root_nar), which also keeps the size.
    pub fn note_root_hash(&self, root: &Node, kind: RootHashKind, hash: Hash) {
        let nar_size = match kind {
            RootHashKind::Nar(_) => self
                .root_hashes()
                .inner
                .lock()
                .map
                .get(&(root.clone(), RootHashKind::Nar(HashAlgo::Sha256)))
                .and_then(|v| v.nar_size),
            RootHashKind::Git(_) => None,
        };
        self.root_hashes()
            .insert(root, kind, RootHash { hash, nar_size });
    }

    /// Records `nar` (narHash and narSize) for the tree `root`: called by
    /// every ingest, which computes both over the bytes it verified.
    pub(crate) fn note_root_nar(&self, root: &Node, nar: &NarDigest) {
        self.root_hashes().insert(
            root,
            RootHashKind::Nar(HashAlgo::Sha256),
            RootHash {
                hash: nar.hash.clone(),
                nar_size: Some(nar.size),
            },
        );
    }

    /// The narHash and narSize of the tree `root`: from the cache, or
    /// rendered from the CAS (every object verified as it is read) and
    /// then cached. This is the lookup a tree upload by root needs
    /// (`docs/m7-design.md` §7 item 5): the daemon has the root it built
    /// from verified blobs, but not the NAR bytes.
    ///
    /// A hit does not check that the tree's objects are still present.
    pub fn root_nar_digest(&self, root: &Node) -> Result<NarDigest, StoreError> {
        let kind = RootHashKind::Nar(HashAlgo::Sha256);
        if let Some(RootHash {
            hash,
            nar_size: Some(size),
        }) = self.root_hashes().get(root, kind)
        {
            return Ok(NarDigest { hash, size });
        }
        let nar = self.render_nar_digest(root)?;
        self.note_root_nar(root, &nar);
        Ok(nar)
    }

    /// The narHash and narSize of `root`, rendered from the CAS (never
    /// from the cache).
    pub fn render_nar_digest(&self, root: &Node) -> Result<NarDigest, StoreError> {
        let sink = BufWriter::with_capacity(256 * 1024, NarHasher::new(io::sink()));
        let sink = self.write_nar_node(root, sink)?;
        let hasher = sink
            .into_inner()
            .map_err(|e| StoreError::io("hash", "rendered NAR")(e.into_error()))?;
        let (_, hash, size) = hasher.finish();
        Ok(NarDigest { hash, size })
    }

    /// The [`RootHashCache`] counters.
    pub fn root_hash_stats(&self) -> RootHashStats {
        self.root_hashes().stats()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::StoreConfig;
    use crate::testutil::TestDir;

    /// The NAR of a directory with one `len`-byte file `f` and a symlink.
    fn nar(len: usize, seed: u8) -> Vec<u8> {
        let mut w = NarWriter::new(Vec::new()).unwrap();
        w.directory().unwrap();
        w.entry(b"f").unwrap();
        w.file(false, len as u64).unwrap();
        let data: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(31) ^ seed)
            .collect();
        w.write_all(&data).unwrap();
        w.entry(b"l").unwrap();
        w.symlink(b"f").unwrap();
        w.end_directory().unwrap();
        w.finish().unwrap()
    }

    fn open(dir: &TestDir) -> Store {
        Store::open(dir.path(), StoreConfig::isolated()).unwrap()
    }

    #[test]
    fn ingest_fills_the_cache_for_large_trees() {
        let dir = TestDir::new().unwrap();
        let store = open(&dir);
        let ing = store.ingest_nar(&nar(300 * 1024, 1)[..], None).unwrap();
        assert_eq!(store.root_hash_stats().entries, 1);
        let before = store.root_hash_stats().hits;
        assert_eq!(store.root_nar_digest(ing.root()).unwrap(), *ing.nar());
        assert_eq!(store.root_hash_stats().hits, before + 1);
        assert_eq!(store.render_nar_digest(ing.root()).unwrap(), *ing.nar());
    }

    #[test]
    fn small_trees_are_rendered_not_cached() {
        let dir = TestDir::new().unwrap();
        let store = open(&dir);
        let ing = store.ingest_nar(&nar(1000, 2)[..], None).unwrap();
        assert_eq!(store.root_hash_stats().entries, 0);
        assert_eq!(store.root_nar_digest(ing.root()).unwrap(), *ing.nar());
        assert_eq!(store.root_hash_stats().entries, 0);
        // Other kinds follow the narHash entry: none for a small tree.
        let kind = RootHashKind::Git(HashAlgo::Sha1);
        store.note_root_hash(ing.root(), kind, Hash::compute(HashAlgo::Sha1, b"x"));
        assert_eq!(store.cached_root_hash(ing.root(), kind), None);
    }

    #[test]
    fn other_kinds_are_kept_beside_the_nar_hash() {
        let dir = TestDir::new().unwrap();
        let store = open(&dir);
        let ing = store.ingest_nar(&nar(300 * 1024, 3)[..], None).unwrap();
        let kind = RootHashKind::Git(HashAlgo::Sha1);
        assert_eq!(store.cached_root_hash(ing.root(), kind), None);
        let h = Hash::compute(HashAlgo::Sha1, b"tree");
        store.note_root_hash(ing.root(), kind, h.clone());
        assert_eq!(store.cached_root_hash(ing.root(), kind), Some(h));
        // A different tree (one byte changed) is a different root.
        let other = store.ingest_nar(&nar(300 * 1024, 4)[..], None).unwrap();
        assert_ne!(other.root(), ing.root());
        assert_eq!(store.cached_root_hash(other.root(), kind), None);
    }

    #[test]
    fn the_cache_is_bounded() {
        let cache = RootHashCache::default();
        let file = |i: usize| Node::File {
            digest: BlobDigest::from_bytes(*blake3::hash(&i.to_le_bytes()).as_bytes()),
            size: ROOT_HASH_MIN_NAR,
            executable: false,
        };
        let kind = RootHashKind::Git(HashAlgo::Sha1);
        let v = RootHash {
            hash: Hash::compute(HashAlgo::Sha1, b""),
            nar_size: None,
        };
        for i in 0..=ROOT_HASH_CAPACITY {
            cache.insert(&file(i), kind, v.clone());
        }
        assert_eq!(cache.stats().entries, ROOT_HASH_CAPACITY);
        assert!(cache.get(&file(0), kind).is_none());
        assert!(cache.get(&file(ROOT_HASH_CAPACITY), kind).is_some());
    }
}
