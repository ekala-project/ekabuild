//! Path manifests (`ekm.v1`, `docs/m4-design.md` §2.3, §5.3) from the
//! store: [`Store::path_manifest`], the tree walk ([`tree_of`]), every
//! object of a tree ([`object_keys`]), and NAR rendering from a manifest's
//! own tree ([`render_manifest`]).
//!
//! The walk is over an [`ObjectStore`] alone, so a tool can use it over an
//! in-memory index (`ekabuild push`); [`Store::path_manifest`] adds the
//! statement from the DB.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{self, Write};

use ekabuild_core::{StoreDir, StorePath};
use ekabuild_db::{Db, PathState};
use ekabuild_nar::NarWriter;
use ekacas::chunking::is_chunked;
use ekacas::{
    BlobDigest, BlobIndex, BlobVerifier, Directory, DirectoryDigest, Layout, Node, PathManifest,
    Statement, Tree,
};

use crate::error::StoreError;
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
