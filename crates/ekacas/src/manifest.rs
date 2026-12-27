//! Path manifests (`ekm.v1`, `cas/v1/m/<hashpart>.ekm`): everything a CAS
//! client needs to substitute one store path (Decision 30 D3).
//!
//! A manifest has three parts:
//!
//! 1. the **statement** ([`Statement`]): what signatures cover — store path,
//!    narHash, narSize, references, deriver, CA, and the root [`Node`] of the
//!    path's Merkle tree;
//! 2. the **tree** ([`Tree`]): every directory and blob index of the path,
//!    authenticated through the root digest;
//! 3. the **layout** ([`Layout`]): unauthenticated hints saying which pack
//!    holds which object, rewritable without the signing key.
//!
//! The file is one zstd frame ([`PathManifest::encode`]); its content is a
//! frozen binary encoding ([`PathManifest::encode_content`]), defined byte
//! by byte in `FORMATS.md` (§ Manifest). The encoding is canonical: every
//! value has exactly one content encoding, and
//! [`PathManifest::decode_content`] rejects anything else (unsorted or
//! duplicate entries, unknown flags, directories out of walk order,
//! unreferenced objects, trailing bytes, …). Every count and length is
//! checked against the remaining input before it drives an allocation.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use crate::blob::{BlobIndex, BlobIndexError};
use crate::chunking::CHUNK_THRESHOLD;
use crate::digest::{BlobDigest, DIGEST_LEN, Digest, DirectoryDigest};
use crate::directory::{DecodeError, Directory};
use crate::frame::{self, FrameError};
use crate::keys::Signature;
use crate::name::{SymlinkTarget, SymlinkTargetError};
use crate::node::Node;
use crate::pack::{ObjectKind, PACK_HEADER_LEN, RECORD_HEADER_LEN, header_len};
use crate::store_path::{StorePathError, split_store_path};

/// Magic at the start of the manifest content.
pub const MANIFEST_MAGIC: [u8; 4] = *b"EKM1";
/// Flag bit: a delta section follows the locations (M4b). Set iff the
/// section is non-empty.
pub const FLAG_DELTAS: u32 = 1;
/// All flag bits a v1 decoder knows.
pub const KNOWN_FLAGS: u32 = FLAG_DELTAS;
/// Cap on the compressed manifest file.
pub const MAX_COMPRESSED_LEN: usize = 64 << 20;
/// Cap on the decompressed manifest content.
pub const MAX_CONTENT_LEN: u64 = 512 << 20;
/// Cap on every length-prefixed string.
pub const MAX_STRING_LEN: usize = 4096;
/// Maximum node depth (the root is at depth 0), as NAR (`NAR_MAX_DEPTH`).
pub const MAX_DEPTH: usize = 64;

/// Node kind byte of the root node: a directory (as `directory.v1`).
pub const NODE_DIRECTORY: u8 = 0;
/// Node kind byte of the root node: a regular file.
pub const NODE_FILE: u8 = 1;
/// Node kind byte of the root node: a symlink.
pub const NODE_SYMLINK: u8 = 2;

pub(crate) const LOCATION_LEN: usize = 1 + DIGEST_LEN + 4 + 8 + 4;
pub(crate) const DELTA_LEN: usize = 2 * DIGEST_LEN + 4 + 8 + 4;

/// Why a manifest (or a part of one) is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ManifestError {
    /// The zstd frame was rejected.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// The content is shorter than its encoding says.
    #[error("manifest is truncated")]
    Truncated,
    /// Bytes follow the last section.
    #[error("{0} trailing bytes after the manifest")]
    TrailingBytes(usize),
    /// The content does not start with `EKM1`.
    #[error("bad manifest magic")]
    BadMagic,
    /// Flag bits a v1 decoder does not know.
    #[error("unknown manifest flags {0:#x}")]
    UnknownFlags(u32),
    /// A count exceeds what the remaining input could hold.
    #[error("{0} count exceeds the remaining input")]
    CountTooLarge(&'static str),
    /// A string exceeds [`MAX_STRING_LEN`] or is not UTF-8.
    #[error("invalid {0} string")]
    BadString(&'static str),
    /// A store path is malformed.
    #[error(transparent)]
    StorePath(#[from] StorePathError),
    /// A reference or the deriver is in another store directory.
    #[error("'{0}' is not in the manifest's store directory")]
    OtherStoreDir(String),
    /// The deriver is not a `.drv` store path.
    #[error("deriver '{0}' is not a derivation")]
    BadDeriver(String),
    /// The CA field is not printable ASCII.
    #[error("invalid ca field")]
    BadCa,
    /// `nar_size` is zero.
    #[error("nar_size is zero")]
    ZeroNarSize,
    /// A list is not strictly ascending (unsorted or duplicated).
    #[error("{0} are not strictly ascending")]
    Unsorted(&'static str),
    /// A signature does not parse or is not in canonical text form.
    #[error("invalid or non-canonical signature '{0}'")]
    BadSignature(String),
    /// An unknown node kind or executable byte, or a bad symlink target.
    #[error("invalid root node: {0}")]
    BadNode(String),
    /// A directory does not decode as `directory.v1`.
    #[error("invalid directory: {0}")]
    Directory(#[from] DecodeError),
    /// A blob index does not decode as `blob.v1`.
    #[error("invalid blob index: {0}")]
    BlobIndex(#[from] BlobIndexError),
    /// A directory of the tree is missing.
    #[error("directory {0} is missing")]
    MissingDirectory(DirectoryDigest),
    /// Directories are not exactly the tree's, in walk order, each once.
    #[error("directories are not the tree's in walk order")]
    DirectoryOrder,
    /// A node's recorded directory size disagrees with the directory.
    #[error("directory {0} size does not match its node")]
    DirectorySize(DirectoryDigest),
    /// The tree is deeper than [`MAX_DEPTH`].
    #[error("tree is deeper than {MAX_DEPTH}")]
    TooDeep,
    /// One blob digest appears with two sizes.
    #[error("blob {0} appears with different sizes")]
    InconsistentBlobSize(BlobDigest),
    /// A chunked file has no blob index.
    #[error("blob index for {0} is missing")]
    MissingBlobIndex(BlobDigest),
    /// A blob index for no chunked file of the tree.
    #[error("blob index for {0} is not referenced by the tree")]
    UnexpectedBlobIndex(BlobDigest),
    /// A blob index whose total size is not the file's.
    #[error("blob index for {0} has the wrong total size")]
    BlobIndexSize(BlobDigest),
    /// The files of the tree are larger than the NAR.
    #[error("file sizes exceed nar_size")]
    FilesExceedNarSize,
    /// A pack URL is malformed.
    #[error("invalid pack url '{0}'")]
    BadPackUrl(String),
    /// A pack URL that no location references.
    #[error("pack url '{0}' is unused")]
    UnusedPackUrl(String),
    /// A location is malformed.
    #[error("invalid location: {0}")]
    BadLocation(&'static str),
    /// The delta flag is set with an empty section.
    #[error("delta flag set with no deltas")]
    EmptyDeltas,
    /// A partial tree (from an `ekm.v2` manifest with a base) where a
    /// complete one is required.
    #[error("the tree is partial")]
    PartialTree,
    /// The base path of an `ekm.v2` manifest is invalid.
    #[error("invalid base path '{0}'")]
    BadBase(String),
    /// The location bitmap of an `ekm.v2` manifest has bits past its chunk
    /// list set.
    #[error("location bitmap has bits past the chunk list")]
    BadBitmap,
}

/// The signed statement of a manifest: what `Sig` and `CASSig` cover.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Statement {
    /// The full store path.
    pub store_path: String,
    /// SHA-256 of the NAR serialisation.
    pub nar_hash: [u8; 32],
    /// Size of the NAR serialisation (non-zero).
    pub nar_size: u64,
    /// References as full store paths, in the same store directory.
    pub references: BTreeSet<String>,
    /// The deriver's full store path, if known.
    pub deriver: Option<String>,
    /// The content address (`text:…`/`fixed:…`), if any. Not interpreted.
    pub ca: Option<String>,
    /// The root node of the path's Merkle tree.
    pub root: Node,
}

impl Statement {
    /// Checks the syntax of every field.
    pub fn validate(&self) -> Result<(), ManifestError> {
        let (dir, _) = split_store_path(&self.store_path)?;
        for r in &self.references {
            check_same_dir(dir, r)?;
        }
        if let Some(d) = &self.deriver {
            check_same_dir(dir, d)?;
            if !d.ends_with(".drv") {
                return Err(ManifestError::BadDeriver(d.clone()));
            }
        }
        if let Some(ca) = &self.ca
            && (ca.is_empty()
                || ca.len() > MAX_STRING_LEN
                || !ca.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(ManifestError::BadCa);
        }
        if self.nar_size == 0 {
            return Err(ManifestError::ZeroNarSize);
        }
        Ok(())
    }

    /// The store path's hash part.
    pub fn hash_part(&self) -> Result<&str, StorePathError> {
        split_store_path(&self.store_path).map(|(_, base)| &base[..32])
    }
}

pub(crate) fn check_same_dir(dir: &str, path: &str) -> Result<(), ManifestError> {
    let (d, _) = split_store_path(path)?;
    if d != dir {
        return Err(ManifestError::OtherStoreDir(path.to_owned()));
    }
    Ok(())
}

/// The directories and blob indexes of a path, in canonical order.
///
/// Directories are in **walk order**: a depth-first pre-order walk from the
/// root, entries in name order, each distinct directory at its first visit.
/// Blob indexes are those of every file above `CHUNK_THRESHOLD`, by digest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tree {
    directories: Vec<Directory>,
    blob_indexes: BTreeMap<BlobDigest, BlobIndex>,
    partial: bool,
}

impl Tree {
    /// Builds the tree of `root` from its directories and blob indexes, in
    /// any order. Fails if one is missing, or if any is not part of the
    /// tree. Duplicates are ignored.
    pub fn new(
        root: &Node,
        directories: impl IntoIterator<Item = Directory>,
        blob_indexes: impl IntoIterator<Item = (BlobDigest, BlobIndex)>,
    ) -> Result<Self, ManifestError> {
        let mut by_digest: HashMap<DirectoryDigest, Directory> = HashMap::new();
        for d in directories {
            by_digest.entry(d.digest()).or_insert(d);
        }
        let blob_indexes: BTreeMap<_, _> = blob_indexes.into_iter().collect();
        let walk = walk(root, |d| by_digest.get(d))?;
        if walk.order.len() != by_digest.len() {
            return Err(ManifestError::DirectoryOrder);
        }
        check_blobs(&walk.blobs, &blob_indexes)?;
        let directories = walk
            .order
            .iter()
            .filter_map(|d| by_digest.remove(d))
            .collect();
        Ok(Self {
            directories,
            blob_indexes,
            partial: false,
        })
    }

    /// A **partial** tree: the directories and blob indexes an `ekm.v2`
    /// manifest with a base carries ([`crate::manifest_v2`]), the rest
    /// being those of the base path, which the client holds. Directories
    /// are in the given order. A partial tree is never encoded as `ekm.v1`
    /// ([`PathManifest::validate`] rejects it).
    pub fn partial(
        directories: Vec<Directory>,
        blob_indexes: BTreeMap<BlobDigest, BlobIndex>,
    ) -> Self {
        Self {
            directories,
            blob_indexes,
            partial: true,
        }
    }

    /// Whether this tree is [partial](Self::partial).
    pub fn is_partial(&self) -> bool {
        self.partial
    }

    /// The directories, root first, in walk order.
    pub fn directories(&self) -> &[Directory] {
        &self.directories
    }

    /// The blob indexes, by blob digest.
    pub fn blob_indexes(&self) -> &BTreeMap<BlobDigest, BlobIndex> {
        &self.blob_indexes
    }

    /// The sum of the sizes of every file of the tree under `root`, counted
    /// once per occurrence, or `None` if the tree is not `root`'s.
    pub fn file_bytes(&self, root: &Node) -> Option<u64> {
        let map: HashMap<_, _> = self.directories.iter().map(|d| (d.digest(), d)).collect();
        walk(root, |d| map.get(d).copied())
            .ok()
            .map(|w| w.file_bytes)
    }
}

/// A walk of a tree from its root.
pub(crate) struct Walk {
    pub(crate) order: Vec<DirectoryDigest>,
    pub(crate) blobs: BTreeMap<BlobDigest, u64>,
    pub(crate) file_bytes: u64,
}

#[derive(Clone, Copy)]
struct DirInfo {
    height: usize,
    file_bytes: u64,
}

pub(crate) fn walk<'a>(
    root: &Node,
    get: impl Fn(&DirectoryDigest) -> Option<&'a Directory>,
) -> Result<Walk, ManifestError> {
    struct W<'a, F> {
        get: F,
        order: Vec<DirectoryDigest>,
        seen: HashMap<DirectoryDigest, DirInfo>,
        blobs: BTreeMap<BlobDigest, u64>,
        _p: std::marker::PhantomData<&'a ()>,
    }
    impl<'a, F: Fn(&DirectoryDigest) -> Option<&'a Directory>> W<'a, F> {
        fn file(&mut self, digest: BlobDigest, size: u64) -> Result<(), ManifestError> {
            match self.blobs.get(&digest) {
                Some(&s) if s != size => Err(ManifestError::InconsistentBlobSize(digest)),
                Some(_) => Ok(()),
                None => {
                    self.blobs.insert(digest, size);
                    Ok(())
                }
            }
        }

        /// Visits a directory node at `depth`; returns its info.
        fn dir(
            &mut self,
            digest: DirectoryDigest,
            size: u64,
            depth: usize,
        ) -> Result<DirInfo, ManifestError> {
            if let Some(info) = self.seen.get(&digest).copied() {
                if depth + info.height >= MAX_DEPTH {
                    return Err(ManifestError::TooDeep);
                }
                return Ok(info);
            }
            let dir = (self.get)(&digest).ok_or(ManifestError::MissingDirectory(digest))?;
            if dir.size() != size {
                return Err(ManifestError::DirectorySize(digest));
            }
            if !dir.is_empty() && depth + 1 >= MAX_DEPTH {
                return Err(ManifestError::TooDeep);
            }
            self.order.push(digest);
            let mut info = DirInfo {
                height: 0,
                file_bytes: 0,
            };
            for (_, node) in dir {
                info.height = info.height.max(1);
                match node {
                    Node::Directory { digest, size } => {
                        let child = self.dir(*digest, *size, depth + 1)?;
                        info.height = info.height.max(child.height + 1);
                        info.file_bytes = info.file_bytes.saturating_add(child.file_bytes);
                    }
                    Node::File { digest, size, .. } => {
                        self.file(*digest, *size)?;
                        info.file_bytes = info.file_bytes.saturating_add(*size);
                    }
                    Node::Symlink { .. } => {}
                }
            }
            self.seen.insert(digest, info);
            Ok(info)
        }
    }
    let mut w = W {
        get,
        order: Vec::new(),
        seen: HashMap::new(),
        blobs: BTreeMap::new(),
        _p: std::marker::PhantomData,
    };
    let file_bytes = match root {
        Node::Directory { digest, size } => w.dir(*digest, *size, 0)?.file_bytes,
        Node::File { digest, size, .. } => {
            w.file(*digest, *size)?;
            *size
        }
        Node::Symlink { .. } => 0,
    };
    // Only chunked blobs have an index.
    w.blobs.retain(|_, size| *size > CHUNK_THRESHOLD);
    Ok(Walk {
        order: w.order,
        blobs: w.blobs,
        file_bytes,
    })
}

pub(crate) fn check_blobs(
    needed: &BTreeMap<BlobDigest, u64>,
    have: &BTreeMap<BlobDigest, BlobIndex>,
) -> Result<(), ManifestError> {
    for (d, size) in needed {
        let idx = have.get(d).ok_or(ManifestError::MissingBlobIndex(*d))?;
        if idx.total_size() != *size {
            return Err(ManifestError::BlobIndexSize(*d));
        }
    }
    if let Some(d) = have.keys().find(|d| !needed.contains_key(d)) {
        return Err(ManifestError::UnexpectedBlobIndex(*d));
    }
    Ok(())
}

/// Where a record lives: a pack URL (relative to the cache root), the
/// record's offset in it, and the record's length (header plus data).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Location {
    /// Pack URL relative to the cache root, e.g. `cas/v1/p/<hex>.ekbp`.
    pub pack: Arc<str>,
    /// Offset of the record (its magic) in the pack.
    pub offset: u64,
    /// Length of the whole record.
    pub record_len: u32,
}

/// Checks a pack URL: non-empty, at most [`MAX_STRING_LEN`] bytes, relative,
/// made of `/`-separated segments of `[A-Za-z0-9._~-]` that are neither
/// empty nor `.`/`..`.
pub fn is_valid_pack_url(url: &str) -> bool {
    !url.is_empty()
        && url.len() <= MAX_STRING_LEN
        && url.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        })
}

pub(crate) fn check_location(loc: &Location, min_len: usize) -> Result<(), ManifestError> {
    if !is_valid_pack_url(&loc.pack) {
        return Err(ManifestError::BadPackUrl(loc.pack.to_string()));
    }
    if loc.offset < PACK_HEADER_LEN {
        return Err(ManifestError::BadLocation("offset inside the pack header"));
    }
    if (loc.record_len as usize) < min_len {
        return Err(ManifestError::BadLocation("record shorter than its header"));
    }
    if loc.offset.checked_add(u64::from(loc.record_len)).is_none() {
        return Err(ManifestError::BadLocation("record end overflows"));
    }
    Ok(())
}

/// The unauthenticated layout hints of a manifest: object locations and
/// (M4b) delta locations. Canonical by construction.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Layout {
    locations: BTreeMap<(ObjectKind, Digest), Location>,
    deltas: BTreeMap<(BlobDigest, BlobDigest), Location>,
}

impl Layout {
    /// An empty layout (as pushed: the server fills in its own).
    pub fn new() -> Self {
        Self::default()
    }

    /// Records where object `(kind, digest)` lives, replacing any previous
    /// location.
    pub fn insert(
        &mut self,
        kind: ObjectKind,
        digest: Digest,
        loc: Location,
    ) -> Result<(), ManifestError> {
        check_location(&loc, header_len(kind))?;
        self.locations.insert((kind, digest), loc);
        Ok(())
    }

    /// Records a delta record (M4b) from blob `base` to blob `target`.
    pub fn insert_delta(
        &mut self,
        target: BlobDigest,
        base: BlobDigest,
        loc: Location,
    ) -> Result<(), ManifestError> {
        if target == base {
            return Err(ManifestError::BadLocation("delta from a blob to itself"));
        }
        check_location(&loc, RECORD_HEADER_LEN)?;
        self.deltas.insert((target, base), loc);
        Ok(())
    }

    /// The location of `(kind, digest)`.
    pub fn get(&self, kind: ObjectKind, digest: Digest) -> Option<&Location> {
        self.locations.get(&(kind, digest))
    }

    /// Every object location, sorted by `(kind, digest)`.
    pub fn locations(&self) -> &BTreeMap<(ObjectKind, Digest), Location> {
        &self.locations
    }

    /// Every delta location, sorted by `(target, base)`.
    pub fn deltas(&self) -> &BTreeMap<(BlobDigest, BlobDigest), Location> {
        &self.deltas
    }

    /// Number of object locations.
    pub fn len(&self) -> usize {
        self.locations.len()
    }

    /// Whether the layout has no locations and no deltas.
    pub fn is_empty(&self) -> bool {
        self.locations.is_empty() && self.deltas.is_empty()
    }

    /// The distinct pack URLs, sorted (the encoded pack table).
    pub fn pack_urls(&self) -> BTreeSet<Arc<str>> {
        self.locations
            .values()
            .chain(self.deltas.values())
            .map(|l| Arc::clone(&l.pack))
            .collect()
    }
}

/// A decoded path manifest. See the [module docs](self).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathManifest {
    /// The signed statement.
    pub statement: Statement,
    /// Stock signatures (over the `1;` fingerprint).
    pub sigs: BTreeSet<Signature>,
    /// `CASSig`s (over the `ekacas-1;` fingerprint).
    pub cas_sigs: BTreeSet<Signature>,
    /// Directories and blob indexes, authenticated through the root.
    pub tree: Tree,
    /// Unauthenticated location hints.
    pub layout: Layout,
}

impl PathManifest {
    /// Validates the manifest as [`decode_content`](Self::decode_content)
    /// would: statement syntax, signatures, the tree against the root, and
    /// file sizes against `nar_size`.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.tree.partial {
            return Err(ManifestError::PartialTree);
        }
        self.statement.validate()?;
        for s in self.sigs.iter().chain(&self.cas_sigs) {
            check_signature(s)?;
        }
        let map: HashMap<_, _> = self
            .tree
            .directories
            .iter()
            .map(|d| (d.digest(), d))
            .collect();
        let w = walk(&self.statement.root, |d| map.get(d).copied())?;
        if w.order.len() != self.tree.directories.len()
            || w.order
                .iter()
                .zip(&self.tree.directories)
                .any(|(a, b)| *a != b.digest())
        {
            return Err(ManifestError::DirectoryOrder);
        }
        check_blobs(&w.blobs, &self.tree.blob_indexes)?;
        if w.file_bytes > self.statement.nar_size {
            return Err(ManifestError::FilesExceedNarSize);
        }
        Ok(())
    }

    /// The canonical (uncompressed) `ekm.v1` content.
    pub fn encode_content(&self) -> Result<Vec<u8>, ManifestError> {
        self.validate()?;
        let s = &self.statement;
        let mut out = Vec::new();
        out.extend_from_slice(&MANIFEST_MAGIC);
        let flags = if self.layout.deltas.is_empty() {
            0
        } else {
            FLAG_DELTAS
        };
        put_u32(&mut out, flags);
        put_str(&mut out, s.store_path.as_bytes());
        out.extend_from_slice(&s.nar_hash);
        put_u64(&mut out, s.nar_size);
        put_count(&mut out, s.references.len())?;
        for r in &s.references {
            put_str(&mut out, r.as_bytes());
        }
        put_str(&mut out, s.deriver.as_deref().unwrap_or("").as_bytes());
        put_str(&mut out, s.ca.as_deref().unwrap_or("").as_bytes());
        put_node(&mut out, &s.root);
        for sigs in [&self.sigs, &self.cas_sigs] {
            put_count(&mut out, sigs.len())?;
            for sig in sigs {
                put_str(&mut out, sig.to_string().as_bytes());
            }
        }
        put_count(&mut out, self.tree.directories.len())?;
        for d in &self.tree.directories {
            let enc = d.encode();
            put_count(&mut out, enc.len())?;
            out.extend_from_slice(&enc);
        }
        put_count(&mut out, self.tree.blob_indexes.len())?;
        for (d, idx) in &self.tree.blob_indexes {
            out.extend_from_slice(d.as_bytes());
            let enc = idx.encode();
            put_count(&mut out, enc.len())?;
            out.extend_from_slice(&enc);
        }
        let urls: Vec<Arc<str>> = self.layout.pack_urls().into_iter().collect();
        put_count(&mut out, urls.len())?;
        for u in &urls {
            put_str(&mut out, u.as_bytes());
        }
        let index = |u: &Arc<str>| urls.binary_search(u).unwrap_or_default() as u32;
        put_count(&mut out, self.layout.locations.len())?;
        for ((kind, digest), loc) in &self.layout.locations {
            out.push(*kind as u8);
            out.extend_from_slice(digest.as_bytes());
            put_loc(&mut out, index(&loc.pack), loc);
        }
        if flags & FLAG_DELTAS != 0 {
            put_count(&mut out, self.layout.deltas.len())?;
            for ((target, base), loc) in &self.layout.deltas {
                out.extend_from_slice(target.as_bytes());
                out.extend_from_slice(base.as_bytes());
                put_loc(&mut out, index(&loc.pack), loc);
            }
        }
        if out.len() as u64 > MAX_CONTENT_LEN {
            return Err(ManifestError::CountTooLarge("manifest content"));
        }
        Ok(out)
    }

    /// The manifest file: [`encode_content`](Self::encode_content) in one
    /// zstd frame.
    pub fn encode(&self) -> Result<Vec<u8>, ManifestError> {
        self.encode_level(frame::ZSTD_LEVEL)
    }

    /// As [`PathManifest::encode`] at zstd `level` (the content, and so
    /// the decoded manifest, is the same at every level).
    pub fn encode_level(&self, level: i32) -> Result<Vec<u8>, ManifestError> {
        let content = self.encode_content()?;
        let z = frame::compress_level(&content, level)
            .map_err(|e| ManifestError::Frame(FrameError::Decompress(e.to_string())))?;
        if z.len() > MAX_COMPRESSED_LEN {
            return Err(ManifestError::Frame(FrameError::CompressedTooLarge {
                len: z.len(),
                max: MAX_COMPRESSED_LEN,
            }));
        }
        Ok(z)
    }

    /// Decodes a manifest file: one zstd frame of at most
    /// [`MAX_COMPRESSED_LEN`] bytes declaring at most [`MAX_CONTENT_LEN`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ManifestError> {
        let content = frame::decompress_bounded(bytes, MAX_COMPRESSED_LEN, MAX_CONTENT_LEN)?;
        Self::decode_content(&content)
    }

    /// Strictly decodes canonical `ekm.v1` content.
    pub fn decode_content(bytes: &[u8]) -> Result<Self, ManifestError> {
        if bytes.len() as u64 > MAX_CONTENT_LEN {
            return Err(ManifestError::CountTooLarge("manifest content"));
        }
        let mut r = Reader(bytes);
        if r.take(4)? != MANIFEST_MAGIC {
            return Err(ManifestError::BadMagic);
        }
        let flags = r.u32()?;
        if flags & !KNOWN_FLAGS != 0 {
            return Err(ManifestError::UnknownFlags(flags));
        }
        let store_path = r.string("store path")?;
        let nar_hash: [u8; 32] = r.array()?;
        let nar_size = r.u64()?;
        let n = r.count(4, "reference")?;
        let mut references = BTreeSet::new();
        let mut prev: Option<String> = None;
        for _ in 0..n {
            let s = r.string("reference")?;
            if prev.as_ref().is_some_and(|p| *p >= s) {
                return Err(ManifestError::Unsorted("references"));
            }
            prev = Some(s.clone());
            references.insert(s);
        }
        let deriver = Some(r.string("deriver")?).filter(|s| !s.is_empty());
        let ca = Some(r.string("ca")?).filter(|s| !s.is_empty());
        let root = r.node()?;
        let statement = Statement {
            store_path,
            nar_hash,
            nar_size,
            references,
            deriver,
            ca,
            root,
        };
        statement.validate()?;
        let sigs = r.signatures()?;
        let cas_sigs = r.signatures()?;

        // Tree: directories in walk order, then blob indexes by digest.
        let n = r.count(4 + 8, "directory")?;
        let mut directories = Vec::new();
        let mut by_digest = HashMap::new();
        for _ in 0..n {
            let len = r.u32()? as usize;
            let raw = r.take(len)?;
            let dir = Directory::decode(raw)?;
            let digest = DirectoryDigest::new(Digest::of(raw));
            if by_digest.insert(digest, directories.len()).is_some() {
                return Err(ManifestError::DirectoryOrder);
            }
            directories.push(dir);
        }
        let n = r.count(DIGEST_LEN + 4 + 16, "blob index")?;
        let mut blob_indexes = BTreeMap::new();
        let mut prev: Option<BlobDigest> = None;
        for _ in 0..n {
            let d = BlobDigest::from_bytes(r.array()?);
            if prev.is_some_and(|p| p >= d) {
                return Err(ManifestError::Unsorted("blob indexes"));
            }
            prev = Some(d);
            let len = r.u32()? as usize;
            blob_indexes.insert(d, BlobIndex::decode(r.take(len)?)?);
        }
        let w = walk(&statement.root, |d| {
            by_digest.get(d).map(|&i| &directories[i])
        })?;
        if w.order.len() != directories.len()
            || w.order.iter().enumerate().any(|(i, d)| by_digest[d] != i)
        {
            return Err(ManifestError::DirectoryOrder);
        }
        check_blobs(&w.blobs, &blob_indexes)?;
        if w.file_bytes > statement.nar_size {
            return Err(ManifestError::FilesExceedNarSize);
        }

        // Layout.
        let n = r.count(4, "pack url")?;
        let mut urls: Vec<Arc<str>> = Vec::new();
        for _ in 0..n {
            let u = r.string("pack url")?;
            if !is_valid_pack_url(&u) {
                return Err(ManifestError::BadPackUrl(u));
            }
            if urls.last().is_some_and(|p| **p >= *u) {
                return Err(ManifestError::Unsorted("pack urls"));
            }
            urls.push(Arc::from(u));
        }
        let mut used = vec![false; urls.len()];
        let mut layout = Layout::new();
        let n = r.count(LOCATION_LEN, "location")?;
        for _ in 0..n {
            let k = r.u8()?;
            let kind = ObjectKind::from_u8(k).ok_or(ManifestError::BadLocation("unknown kind"))?;
            let digest = Digest::from_bytes(r.array()?);
            let loc = r.location(&urls, &mut used)?;
            if layout
                .locations
                .last_key_value()
                .is_some_and(|(p, _)| *p >= (kind, digest))
            {
                return Err(ManifestError::Unsorted("locations"));
            }
            layout.insert(kind, digest, loc)?;
        }
        if flags & FLAG_DELTAS != 0 {
            let n = r.count(DELTA_LEN, "delta")?;
            if n == 0 {
                return Err(ManifestError::EmptyDeltas);
            }
            for _ in 0..n {
                let target = BlobDigest::from_bytes(r.array()?);
                let base = BlobDigest::from_bytes(r.array()?);
                let loc = r.location(&urls, &mut used)?;
                if layout
                    .deltas
                    .last_key_value()
                    .is_some_and(|(p, _)| *p >= (target, base))
                {
                    return Err(ManifestError::Unsorted("deltas"));
                }
                layout.insert_delta(target, base, loc)?;
            }
        }
        if let Some(i) = used.iter().position(|u| !u) {
            return Err(ManifestError::UnusedPackUrl(urls[i].to_string()));
        }
        if !r.0.is_empty() {
            return Err(ManifestError::TrailingBytes(r.0.len()));
        }
        Ok(Self {
            statement,
            sigs,
            cas_sigs,
            tree: Tree {
                directories,
                blob_indexes,
                partial: false,
            },
            layout,
        })
    }
}

pub(crate) fn check_signature(s: &Signature) -> Result<(), ManifestError> {
    let text = s.to_string();
    if text.len() > MAX_STRING_LEN || Signature::parse(&text).as_ref() != Ok(s) {
        return Err(ManifestError::BadSignature(text));
    }
    Ok(())
}

pub(crate) fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub(crate) fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub(crate) fn put_count(out: &mut Vec<u8>, n: usize) -> Result<(), ManifestError> {
    let n = u32::try_from(n).map_err(|_| ManifestError::CountTooLarge("encoded"))?;
    put_u32(out, n);
    Ok(())
}

/// Strings are validated to be at most [`MAX_STRING_LEN`] bytes before
/// encoding, so the length always fits.
pub(crate) fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    put_u32(out, s.len() as u32);
    out.extend_from_slice(s);
}

pub(crate) fn put_node(out: &mut Vec<u8>, node: &Node) {
    match node {
        Node::Directory { digest, size } => {
            out.push(NODE_DIRECTORY);
            out.extend_from_slice(digest.as_bytes());
            put_u64(out, *size);
        }
        Node::File {
            digest,
            size,
            executable,
        } => {
            out.push(NODE_FILE);
            out.extend_from_slice(digest.as_bytes());
            put_u64(out, *size);
            out.push(u8::from(*executable));
        }
        Node::Symlink { target } => {
            out.push(NODE_SYMLINK);
            put_str(out, target.as_bytes());
        }
    }
}

pub(crate) fn put_loc(out: &mut Vec<u8>, pack: u32, loc: &Location) {
    put_u32(out, pack);
    put_u64(out, loc.offset);
    put_u32(out, loc.record_len);
}

pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], ManifestError> {
        if self.0.len() < n {
            return Err(ManifestError::Truncated);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], ManifestError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, ManifestError> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u32(&mut self) -> Result<u32, ManifestError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, ManifestError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// A count of entries of at least `min` bytes each.
    pub(crate) fn count(&mut self, min: usize, what: &'static str) -> Result<usize, ManifestError> {
        let n = self.u32()? as usize;
        if n > self.0.len() / min {
            return Err(ManifestError::CountTooLarge(what));
        }
        Ok(n)
    }

    pub(crate) fn bytes(&mut self, what: &'static str) -> Result<&'a [u8], ManifestError> {
        let len = self.u32()? as usize;
        if len > MAX_STRING_LEN {
            return Err(ManifestError::BadString(what));
        }
        self.take(len)
    }

    pub(crate) fn string(&mut self, what: &'static str) -> Result<String, ManifestError> {
        let b = self.bytes(what)?;
        std::str::from_utf8(b)
            .map(str::to_owned)
            .map_err(|_| ManifestError::BadString(what))
    }

    pub(crate) fn node(&mut self) -> Result<Node, ManifestError> {
        Ok(match self.u8()? {
            NODE_DIRECTORY => Node::Directory {
                digest: DirectoryDigest::from_bytes(self.array()?),
                size: self.u64()?,
            },
            NODE_FILE => Node::File {
                digest: BlobDigest::from_bytes(self.array()?),
                size: self.u64()?,
                executable: match self.u8()? {
                    0 => false,
                    1 => true,
                    b => return Err(ManifestError::BadNode(format!("executable byte {b}"))),
                },
            },
            NODE_SYMLINK => Node::Symlink {
                target: SymlinkTarget::new(self.bytes("symlink target")?)
                    .map_err(|e: SymlinkTargetError| ManifestError::BadNode(e.to_string()))?,
            },
            k => return Err(ManifestError::BadNode(format!("kind {k}"))),
        })
    }

    pub(crate) fn signatures(&mut self) -> Result<BTreeSet<Signature>, ManifestError> {
        let n = self.count(4, "signature")?;
        let mut out = BTreeSet::new();
        let mut prev: Option<Signature> = None;
        for _ in 0..n {
            let text = self.string("signature")?;
            let sig =
                Signature::parse(&text).map_err(|_| ManifestError::BadSignature(text.clone()))?;
            if sig.to_string() != text {
                return Err(ManifestError::BadSignature(text));
            }
            if prev.as_ref().is_some_and(|p| *p >= sig) {
                return Err(ManifestError::Unsorted("signatures"));
            }
            prev = Some(sig.clone());
            out.insert(sig);
        }
        Ok(out)
    }

    pub(crate) fn location(
        &mut self,
        urls: &[Arc<str>],
        used: &mut [bool],
    ) -> Result<Location, ManifestError> {
        let pack = self.u32()? as usize;
        let offset = self.u64()?;
        let record_len = self.u32()?;
        let url = urls
            .get(pack)
            .ok_or(ManifestError::BadLocation("pack index out of range"))?;
        used[pack] = true;
        Ok(Location {
            pack: Arc::clone(url),
            offset,
            record_len,
        })
    }
}
