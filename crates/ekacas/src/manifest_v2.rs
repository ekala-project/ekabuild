//! Path manifests, version 2 (`ekm.v2`, M7c WP9, Decision 36): the same
//! statement as [`ekm.v1`](crate::manifest), in fewer bytes.
//!
//! `ekm.v1` carries a path's whole tree and a 49-byte location (with the
//! object's digest) for every object, including the ones a client
//! updating from the previous generation already holds: on the weekly
//! channel update that was 9% of the transfer (concern 129). `ekm.v2`
//! changes two things:
//!
//! 1. **Digests are elided from locations.** The manifest defines its
//!    *chunk list* ([`ManifestV2::chunk_list`]): the distinct chunks its
//!    inline directories and blob indexes name, ascending. A bitmap over
//!    that list says which chunks have a location, and the locations
//!    follow in list order as `(pack, offset, record_len)` only. Only
//!    chunks get locations: directories and blob indexes are inline.
//! 2. **A manifest may name a base path** (the same package in a listed
//!    generation, chosen by name as for deltas: [`crate::delta_base`]). It
//!    then carries only what the base does not have: the directories not
//!    in the base's tree, the blob indexes of files neither in the base
//!    nor produced by one of its deltas, and locations only for chunks not
//!    in the base. A client holds the base (it is valid locally), so the
//!    rest of the tree is in its CAS. Its deltas are those from blobs of
//!    the base, plus every delta of a target that has none from the base.
//!
//! A manifest without a base is complete, like `ekm.v1` minus the
//! location digests. The format is frozen beside `ekm.v1`, byte by byte in
//! `FORMATS.md` §8, with golden vectors in `testdata/cache-v1/`.
//!
//! The encoding is canonical and the decoder strict, as for `ekm.v1`. With
//! a base the decoder cannot check completeness (the base is not in the
//! file), but it checks everything it can: every inline directory is
//! reachable from the root through inline directories (a directory not in
//! the base has no ancestor in the base), every inline blob index is a
//! file of an inline directory (or the root), and sizes agree.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use crate::blob::BlobIndex;
use crate::chunking::CHUNK_THRESHOLD;
use crate::digest::{BlobDigest, DIGEST_LEN, Digest, DirectoryDigest};
use crate::directory::Directory;
use crate::frame::{self, FrameError};
use crate::keys::Signature;
use crate::manifest::{
    DELTA_LEN, Layout, MAX_COMPRESSED_LEN, MAX_CONTENT_LEN, MAX_DEPTH, ManifestError, PathManifest,
    Reader, Statement, Tree, check_blobs, check_same_dir, check_signature, is_valid_pack_url,
    put_count, put_loc, put_node, put_str, put_u32, put_u64, walk,
};
use crate::node::Node;
use crate::pack::ObjectKind;
use crate::store_path::split_store_path;

/// Magic at the start of the `ekm.v2` content.
pub const MANIFEST_V2_MAGIC: [u8; 4] = *b"EKM2";
/// Flag bit: a base path follows the signatures.
pub const FLAG_BASE: u32 = 1;
/// Flag bit: a delta section follows the locations. Set iff non-empty.
pub const FLAG_DELTAS: u32 = 2;
/// All flag bits a v2 decoder knows.
pub const KNOWN_FLAGS: u32 = FLAG_BASE | FLAG_DELTAS;

/// A location without its digest: `u32 pack | u64 offset | u32 record_len`.
const LOCATION_LEN: usize = 4 + 8 + 4;

/// What a base path holds, for [`ManifestV2::based`]: its directories,
/// file blobs and chunks.
#[derive(Debug, Clone, Default)]
pub struct BaseContent {
    directories: HashSet<DirectoryDigest>,
    files: HashSet<BlobDigest>,
    chunks: HashSet<Digest>,
}

impl BaseContent {
    /// The content of the (complete) tree of `root`.
    pub fn of(tree: &Tree, root: &Node) -> Self {
        let mut b = Self::default();
        let file = |b: &mut Self, digest: &BlobDigest, size: u64| {
            b.files.insert(*digest);
            if size <= CHUNK_THRESHOLD {
                b.chunks.insert(digest.digest());
            }
        };
        if let Node::File { digest, size, .. } = root {
            file(&mut b, digest, *size);
        }
        for d in tree.directories() {
            b.directories.insert(d.digest());
            for (_, n) in d {
                if let Node::File { digest, size, .. } = n {
                    file(&mut b, digest, *size);
                }
            }
        }
        for idx in tree.blob_indexes().values() {
            for c in idx.chunks() {
                b.chunks.insert(c.digest.digest());
            }
        }
        b
    }

    /// Whether the base holds file blob `digest`.
    pub fn has_file(&self, digest: &BlobDigest) -> bool {
        self.files.contains(digest)
    }
}

/// A decoded `ekm.v2` manifest. See the [module docs](self).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestV2 {
    /// The signed statement (as `ekm.v1`).
    pub statement: Statement,
    /// Stock signatures (over the `1;` fingerprint).
    pub sigs: BTreeSet<Signature>,
    /// `CASSig`s (over the `ekacas-1;` fingerprint).
    pub cas_sigs: BTreeSet<Signature>,
    /// The base path (a full store path in the same store directory), if
    /// the manifest is relative to one.
    pub base: Option<String>,
    /// The inline directories: all of the tree's without a base, else
    /// those not in the base's tree.
    pub directories: BTreeMap<DirectoryDigest, Directory>,
    /// The inline blob indexes: all of the tree's without a base, else
    /// those of files neither in the base nor targets of its deltas.
    pub blob_indexes: BTreeMap<BlobDigest, BlobIndex>,
    /// Chunk locations (only chunks of the [chunk list](Self::chunk_list))
    /// and deltas.
    pub layout: Layout,
}

impl ManifestV2 {
    /// The complete `ekm.v2` form of `m` (no base): its whole tree, its
    /// chunk locations, its deltas. Locations of directories and blob
    /// indexes are dropped (they are inline).
    pub fn full(m: &PathManifest) -> Result<Self, ManifestError> {
        m.validate()?;
        let mut v = Self {
            statement: m.statement.clone(),
            sigs: m.sigs.clone(),
            cas_sigs: m.cas_sigs.clone(),
            base: None,
            directories: m
                .tree
                .directories()
                .iter()
                .map(|d| (d.digest(), d.clone()))
                .collect(),
            blob_indexes: m.tree.blob_indexes().clone(),
            layout: Layout::new(),
        };
        for c in v.chunk_list() {
            if let Some(loc) = m.layout.get(ObjectKind::Chunk, c) {
                v.layout.insert(ObjectKind::Chunk, c, loc.clone())?;
            }
        }
        for ((t, b), loc) in m.layout.deltas() {
            v.layout.insert_delta(*t, *b, loc.clone())?;
        }
        Ok(v)
    }

    /// The `ekm.v2` form of `m` relative to base path `base_path`, whose
    /// content is `base` (`FORMATS.md` §8.2): only the directories, blob
    /// indexes, chunk locations and deltas a client holding the base
    /// needs.
    pub fn based(
        m: &PathManifest,
        base_path: &str,
        base: &BaseContent,
    ) -> Result<Self, ManifestError> {
        m.validate()?;
        let mut layout = Layout::new();
        let mut delta_targets = HashSet::new();
        for ((t, b), loc) in m.layout.deltas() {
            if base.files.contains(b) && !base.files.contains(t) {
                layout.insert_delta(*t, *b, loc.clone())?;
                delta_targets.insert(*t);
            }
        }
        // Targets with no delta from the base keep all their deltas: the
        // client may hold another base blob (as from `ekm.v1`).
        for ((t, b), loc) in m.layout.deltas() {
            if !base.files.contains(t) && !delta_targets.contains(t) {
                layout.insert_delta(*t, *b, loc.clone())?;
            }
        }
        let mut v = Self {
            statement: m.statement.clone(),
            sigs: m.sigs.clone(),
            cas_sigs: m.cas_sigs.clone(),
            base: Some(base_path.to_owned()),
            directories: m
                .tree
                .directories()
                .iter()
                .filter(|d| !base.directories.contains(&d.digest()))
                .map(|d| (d.digest(), d.clone()))
                .collect(),
            blob_indexes: m
                .tree
                .blob_indexes()
                .iter()
                .filter(|(d, _)| !base.files.contains(d) && !delta_targets.contains(d))
                .map(|(d, i)| (*d, i.clone()))
                .collect(),
            layout,
        };
        for c in v.chunk_list() {
            if !base.chunks.contains(&c)
                && let Some(loc) = m.layout.get(ObjectKind::Chunk, c)
            {
                v.layout.insert(ObjectKind::Chunk, c, loc.clone())?;
            }
        }
        v.validate()?;
        Ok(v)
    }

    /// The chunk list: the distinct chunks named by the root (a file of
    /// at most 64 KiB), the files of at most 64 KiB of the inline
    /// directories, and the inline blob indexes, ascending by digest.
    pub fn chunk_list(&self) -> Vec<Digest> {
        let mut set = BTreeSet::new();
        if let Node::File { digest, size, .. } = &self.statement.root
            && *size <= CHUNK_THRESHOLD
        {
            set.insert(digest.digest());
        }
        for d in self.directories.values() {
            for (_, n) in d {
                if let Node::File { digest, size, .. } = n
                    && *size <= CHUNK_THRESHOLD
                {
                    set.insert(digest.digest());
                }
            }
        }
        for idx in self.blob_indexes.values() {
            for c in idx.chunks() {
                set.insert(c.digest.digest());
            }
        }
        set.into_iter().collect()
    }

    /// The manifest as a [`PathManifest`]: with no base, a complete one
    /// (as `ekm.v1` would decode); with a base, one with a
    /// [partial](Tree::partial) tree (inline directories root first, in
    /// walk order).
    pub fn into_manifest(self) -> Result<PathManifest, ManifestError> {
        let tree = match &self.base {
            None => Tree::new(
                &self.statement.root,
                self.directories.into_values(),
                self.blob_indexes,
            )?,
            Some(_) => {
                let order = partial_walk(&self.statement.root, &self.directories)?;
                let mut dirs = self.directories;
                let directories = order.iter().filter_map(|d| dirs.remove(d)).collect();
                Tree::partial(directories, self.blob_indexes)
            }
        };
        Ok(PathManifest {
            statement: self.statement,
            sigs: self.sigs,
            cas_sigs: self.cas_sigs,
            tree,
            layout: self.layout,
        })
    }

    /// Checks the manifest as [`decode_content`](Self::decode_content)
    /// would.
    pub fn validate(&self) -> Result<(), ManifestError> {
        self.statement.validate()?;
        for s in self.sigs.iter().chain(&self.cas_sigs) {
            check_signature(s)?;
        }
        if let Some(b) = &self.base {
            check_base(&self.statement.store_path, b)?;
        }
        check_tree(
            &self.statement,
            self.base.is_some(),
            &self.directories,
            &self.blob_indexes,
        )?;
        let list: HashSet<Digest> = self.chunk_list().into_iter().collect();
        for (kind, digest) in self.layout.locations().keys() {
            if *kind != ObjectKind::Chunk || !list.contains(digest) {
                return Err(ManifestError::BadLocation(
                    "location of an object outside the chunk list",
                ));
            }
        }
        Ok(())
    }

    /// The canonical (uncompressed) `ekm.v2` content.
    pub fn encode_content(&self) -> Result<Vec<u8>, ManifestError> {
        self.validate()?;
        let s = &self.statement;
        let mut out = Vec::new();
        out.extend_from_slice(&MANIFEST_V2_MAGIC);
        let mut flags = 0;
        if self.base.is_some() {
            flags |= FLAG_BASE;
        }
        if !self.layout.deltas().is_empty() {
            flags |= FLAG_DELTAS;
        }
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
        if let Some(b) = &self.base {
            put_str(&mut out, b.as_bytes());
        }
        put_count(&mut out, self.directories.len())?;
        for d in self.directories.values() {
            let enc = d.encode();
            put_count(&mut out, enc.len())?;
            out.extend_from_slice(&enc);
        }
        put_count(&mut out, self.blob_indexes.len())?;
        for (d, idx) in &self.blob_indexes {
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
        let list = self.chunk_list();
        let mut bitmap = vec![0u8; list.len().div_ceil(8)];
        let mut locs = Vec::new();
        for (i, c) in list.iter().enumerate() {
            if let Some(loc) = self.layout.get(ObjectKind::Chunk, *c) {
                bitmap[i / 8] |= 1 << (i % 8);
                put_loc(&mut locs, index(&loc.pack), loc);
            }
        }
        out.extend_from_slice(&bitmap);
        out.extend_from_slice(&locs);
        if flags & FLAG_DELTAS != 0 {
            put_count(&mut out, self.layout.deltas().len())?;
            for ((target, base), loc) in self.layout.deltas() {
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
    /// zstd frame at `level` (any level decodes alike).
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

    /// [`encode_level`](Self::encode_level) at the default level (3).
    pub fn encode(&self) -> Result<Vec<u8>, ManifestError> {
        self.encode_level(frame::ZSTD_LEVEL)
    }

    /// Decodes a manifest file (the caps of `ekm.v1`).
    pub fn decode(bytes: &[u8]) -> Result<Self, ManifestError> {
        let content = frame::decompress_bounded(bytes, MAX_COMPRESSED_LEN, MAX_CONTENT_LEN)?;
        Self::decode_content(&content)
    }

    /// Strictly decodes canonical `ekm.v2` content.
    pub fn decode_content(bytes: &[u8]) -> Result<Self, ManifestError> {
        if bytes.len() as u64 > MAX_CONTENT_LEN {
            return Err(ManifestError::CountTooLarge("manifest content"));
        }
        let mut r = Reader(bytes);
        if r.take(4)? != MANIFEST_V2_MAGIC {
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
        let base = if flags & FLAG_BASE != 0 {
            let b = r.string("base path")?;
            check_base(&statement.store_path, &b)?;
            Some(b)
        } else {
            None
        };

        let n = r.count(4 + 8, "directory")?;
        let mut directories = BTreeMap::new();
        for _ in 0..n {
            let len = r.u32()? as usize;
            let raw = r.take(len)?;
            let dir = Directory::decode(raw)?;
            let digest = DirectoryDigest::new(Digest::of(raw));
            if directories
                .last_key_value()
                .is_some_and(|(p, _)| *p >= digest)
            {
                return Err(ManifestError::Unsorted("directories"));
            }
            directories.insert(digest, dir);
        }
        let n = r.count(DIGEST_LEN + 4 + 16, "blob index")?;
        let mut blob_indexes = BTreeMap::new();
        for _ in 0..n {
            let d = BlobDigest::from_bytes(r.array()?);
            if blob_indexes.last_key_value().is_some_and(|(p, _)| *p >= d) {
                return Err(ManifestError::Unsorted("blob indexes"));
            }
            let len = r.u32()? as usize;
            blob_indexes.insert(d, BlobIndex::decode(r.take(len)?)?);
        }
        check_tree(&statement, base.is_some(), &directories, &blob_indexes)?;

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
        let mut v = Self {
            statement,
            sigs,
            cas_sigs,
            base,
            directories,
            blob_indexes,
            layout: Layout::new(),
        };
        let list = v.chunk_list();
        let bitmap = r.take(list.len().div_ceil(8))?;
        if !list.len().is_multiple_of(8)
            && let Some(last) = bitmap.last()
            && last >> (list.len() % 8) != 0
        {
            return Err(ManifestError::BadBitmap);
        }
        let set = bitmap
            .iter()
            .map(|b| b.count_ones() as usize)
            .sum::<usize>();
        if set > r.0.len() / LOCATION_LEN {
            return Err(ManifestError::CountTooLarge("location"));
        }
        for (i, c) in list.iter().enumerate() {
            if bitmap[i / 8] & (1 << (i % 8)) != 0 {
                let loc = r.location(&urls, &mut used)?;
                v.layout.insert(ObjectKind::Chunk, *c, loc)?;
            }
        }
        if flags & FLAG_DELTAS != 0 {
            let n = r.count(DELTA_LEN, "delta")?;
            if n == 0 {
                return Err(ManifestError::EmptyDeltas);
            }
            let mut prev = None;
            for _ in 0..n {
                let target = BlobDigest::from_bytes(r.array()?);
                let base = BlobDigest::from_bytes(r.array()?);
                let loc = r.location(&urls, &mut used)?;
                if prev.is_some_and(|p| p >= (target, base)) {
                    return Err(ManifestError::Unsorted("deltas"));
                }
                prev = Some((target, base));
                v.layout.insert_delta(target, base, loc)?;
            }
        }
        if let Some(i) = used.iter().position(|u| !u) {
            return Err(ManifestError::UnusedPackUrl(urls[i].to_string()));
        }
        if !r.0.is_empty() {
            return Err(ManifestError::TrailingBytes(r.0.len()));
        }
        Ok(v)
    }
}

fn check_base(store_path: &str, base: &str) -> Result<(), ManifestError> {
    let (dir, _) = split_store_path(store_path)?;
    split_store_path(base).map_err(|_| ManifestError::BadBase(base.to_owned()))?;
    check_same_dir(dir, base)?;
    if base == store_path {
        return Err(ManifestError::BadBase(base.to_owned()));
    }
    Ok(())
}

/// Checks the inline tree: complete (as `ekm.v1`) without a base; with
/// one, every inline directory reachable from the root through inline
/// directories and every inline blob index a file of the visited part.
fn check_tree(
    statement: &Statement,
    based: bool,
    directories: &BTreeMap<DirectoryDigest, Directory>,
    blob_indexes: &BTreeMap<BlobDigest, BlobIndex>,
) -> Result<(), ManifestError> {
    if !based {
        let w = walk(&statement.root, |d| directories.get(d))?;
        if w.order.len() != directories.len() {
            return Err(ManifestError::DirectoryOrder);
        }
        check_blobs(&w.blobs, blob_indexes)?;
        if w.file_bytes > statement.nar_size {
            return Err(ManifestError::FilesExceedNarSize);
        }
        return Ok(());
    }
    let order = partial_walk(&statement.root, directories)?;
    if order.len() != directories.len() {
        return Err(ManifestError::DirectoryOrder);
    }
    // Files of the visited part: a blob index must be one of them, with
    // the file's size.
    let mut files: HashMap<BlobDigest, u64> = HashMap::new();
    let mut file = |n: &Node| -> Result<(), ManifestError> {
        if let Node::File { digest, size, .. } = n
            && files.insert(*digest, *size).is_some_and(|s| s != *size)
        {
            return Err(ManifestError::InconsistentBlobSize(*digest));
        }
        Ok(())
    };
    file(&statement.root)?;
    for d in directories.values() {
        for (_, n) in d {
            file(n)?;
        }
    }
    for (d, idx) in blob_indexes {
        match files.get(d) {
            Some(&size) if size > CHUNK_THRESHOLD => {
                if idx.total_size() != size {
                    return Err(ManifestError::BlobIndexSize(*d));
                }
            }
            _ => return Err(ManifestError::UnexpectedBlobIndex(*d)),
        }
    }
    Ok(())
}

/// The inline directories reachable from `root` through inline
/// directories, in walk order (depth-first pre-order, entries by name,
/// each at its first visit), with their sizes and depths checked.
fn partial_walk(
    root: &Node,
    directories: &BTreeMap<DirectoryDigest, Directory>,
) -> Result<Vec<DirectoryDigest>, ManifestError> {
    let mut order = Vec::new();
    let mut seen = HashSet::new();
    let Node::Directory { digest, size } = root else {
        return Ok(order);
    };
    // (digest, recorded size, depth)
    let mut stack = vec![(*digest, *size, 0usize)];
    while let Some((digest, size, depth)) = stack.pop() {
        let Some(dir) = directories.get(&digest) else {
            continue;
        };
        if dir.size() != size {
            return Err(ManifestError::DirectorySize(digest));
        }
        if !dir.is_empty() && depth + 1 >= MAX_DEPTH {
            return Err(ManifestError::TooDeep);
        }
        if !seen.insert(digest) {
            continue;
        }
        order.push(digest);
        let children: Vec<_> = dir
            .iter()
            .filter_map(|(_, n)| match n {
                Node::Directory { digest, size } => Some((*digest, *size, depth + 1)),
                _ => None,
            })
            .collect();
        stack.extend(children.into_iter().rev());
    }
    Ok(order)
}
