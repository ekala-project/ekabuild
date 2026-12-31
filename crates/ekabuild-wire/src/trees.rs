//! `ekabuild-trees-1`: tree uploads that send only what the daemon lacks
//! (`docs/m7-design.md` §7 item 5, M7f WP17; `research/iets-inspiration.md`
//! §4c).
//!
//! An unmodified client re-sends a source tree's whole NAR on every
//! evaluation (212 MB for an unchanged nixpkgs, `docs/m7f-eval-results.md`).
//! With this feature the client describes the tree in ekacas's own object
//! model (`ekacas/FORMATS.md` §1: `directory.v1` directories, BLAKE3 blob
//! digests, FastCDC chunks and `blob.v1` indexes), asks which objects the
//! daemon lacks, sends only those, and names the root.
//!
//! **Experimental.** The daemon offers the worker feature
//! [`FEATURE_EKABUILD_TREES`](crate::version::FEATURE_EKABUILD_TREES) only
//! when its `experimental-features` contains `ekabuild-trees`; a stock
//! client never offers it, so stock clients are unaffected. It is not
//! proposed to anyone (Decision 36, design D5).
//!
//! # Operations
//!
//! Private-range opcodes with the framing of [`crate::cas`]: the request
//! body is a framed stream after the opcode, the response body a framed
//! stream after `STDERR_LAST`, errors are recoverable `STDERR_ERROR`s.
//! Bodies use [`crate::cas`]'s encoding (`u64` little-endian, byte strings
//! as a `u64` length then the bytes, 33-byte object keys).
//!
//! | Op | Request | Response |
//! |---|---|---|
//! | [`TreesMissing`](Op::TreesMissing) | keys | the keys the store lacks |
//! | [`TreesPush`](Op::TreesPush) | a record stream ([`crate::cas`], as `CasPushStream`) | [`PushSummary`](crate::cas::PushSummary) |
//! | [`TreesAdd`](Op::TreesAdd) | [`TreeAddRequest`]s | one [`TreeAddResult`] per request |
//!
//! A client runs [`upload_tree`]: `TreesMissing` level by level from the
//! root (a directory the daemon has is not descended into, the `DirRef`
//! of the design: an unchanged subtree costs one key), `TreesPush` of the
//! missing objects, then `TreesAdd`. `TreesAdd` may still answer
//! [`TreeAddResult::Missing`] (an object reported present was collected
//! meanwhile, or a present directory's subtree was incomplete); the client
//! sends those and asks again.
//!
//! # Trust
//!
//! The daemon trusts nothing the client says about content: pushed
//! records are verified (BLAKE3) as they arrive, the tree is walked from
//! the root in the daemon's own CAS, and the narHash, the content address
//! and the store path are the daemon's own computation (or its
//! `RootHashCache` entry, which only ever holds hashes it computed).
//! The added path is content-addressed. Even so, the operations are for
//! trusted clients only (Decision 42 (f), concern 212): `TreesMissing`
//! answers per CAS object (including objects of deleted paths and of
//! pushes never added), finer than `IsValidPath`, and `TreesPush`
//! commits without a quota. The daemon offers the feature only to
//! trusted sessions; untrusted clients use `AddToStore`.
//!
//!
//! # `TreesAdd` encoding
//!
//! Request: `u64 count`, then per request:
//!
//! ```text
//! bytes name                 the store path name
//! u64   method               0 nar, 1 git, 2 flat
//! bytes algo                 "sha256", "sha1", …
//! node  root
//! paths references           u64 count, then base names
//! ```
//!
//! A `node` is `u64 tag`, then for 0 (directory) `[32] digest, u64 size`,
//! for 1 (file) `[32] blob digest, u64 size, u64 executable (0 | 1)`, for 2
//! (symlink) `bytes target`.
//!
//! Response: per request `u64 tag`, then for 0 (added or already valid)
//! `path, [32] narHash (SHA-256), u64 narSize`; for 1 (objects missing)
//! `keys`; for 2 (failed) `bytes message`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::future::Future;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::{HashAlgo, StorePath};
use ekacas::chunking::is_chunked;
use ekacas::pack::{ObjectKind, prepare_record};
use ekacas::{BlobDigest, BlobIndex, ChunkDigest, Directory, DirectoryDigest, Node, SymlinkTarget};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::cas::{ObjectKey, PushSummary, Reader, Writer, encode_record_entry};
use crate::client::{ClientError, ClientResult, WorkerClient};
use crate::error::{Result, WireError};
use crate::worker::Op;

/// Most requests in one `TreesAdd`.
pub const MAX_TREES_ADD: usize = 4096;

/// Most keys in one `TreesMissing` (the client splits larger levels).
pub const MAX_MISSING_KEYS: usize = 1 << 18;

/// Largest `TreesMissing`/`TreesAdd` response a client accepts.
pub const MAX_RESPONSE: u64 = 64 << 20;

/// Bytes of records per piece of a `TreesPush` body.
const PUSH_PIECE: usize = 4 << 20;

fn bad(what: &str) -> WireError {
    WireError::NotSupported(format!("malformed ekabuild-trees body: {what}"))
}

/// The wire key of an object.
pub fn key(kind: ObjectKind, digest: &ekacas::Digest) -> ObjectKey {
    let mut k = [0u8; 33];
    k[0] = kind as u8;
    k[1..].copy_from_slice(digest.as_bytes());
    k
}

/// The key of the object a node refers to (`None` for a symlink): a
/// directory, a blob index for a chunked file, or the single chunk of a
/// small one (`FORMATS.md` §1).
pub fn node_key(node: &Node) -> Option<ObjectKey> {
    match node {
        Node::Directory { digest, .. } => Some(key(ObjectKind::Directory, &digest.digest())),
        Node::File { digest, size, .. } if is_chunked(*size) => {
            Some(key(ObjectKind::BlobIndex, &digest.digest()))
        }
        Node::File { digest, .. } => Some(key(ObjectKind::Chunk, &digest.digest())),
        Node::Symlink { .. } => None,
    }
}

fn digest32(r: &mut Reader<'_>) -> Result<[u8; 32]> {
    let b = r.bytes_exact(32)?;
    let mut d = [0u8; 32];
    d.copy_from_slice(b);
    Ok(d)
}

/// Appends a node ([module docs](self)).
pub fn encode_node(w: &mut Writer, node: &Node) {
    match node {
        Node::Directory { digest, size } => {
            w.u64(0).raw(digest.as_bytes()).u64(*size);
        }
        Node::File {
            digest,
            size,
            executable,
        } => {
            w.u64(1)
                .raw(digest.as_bytes())
                .u64(*size)
                .u64(u64::from(*executable));
        }
        Node::Symlink { target } => {
            w.u64(2).bytes(target.as_bytes());
        }
    }
}

/// Reads a node ([module docs](self)).
pub fn decode_node(r: &mut Reader<'_>) -> Result<Node> {
    Ok(match r.u64()? {
        0 => Node::Directory {
            digest: DirectoryDigest::from_bytes(digest32(r)?),
            size: r.u64()?,
        },
        1 => Node::File {
            digest: BlobDigest::from_bytes(digest32(r)?),
            size: r.u64()?,
            executable: match r.u64()? {
                0 => false,
                1 => true,
                _ => return Err(bad("executable flag")),
            },
        },
        2 => Node::Symlink {
            target: SymlinkTarget::new(r.bytes()?.to_vec()).map_err(|_| bad("symlink target"))?,
        },
        _ => return Err(bad("node tag")),
    })
}

/// One path of a `TreesAdd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeAddRequest {
    /// The store path name.
    pub name: String,
    /// `nar`, `git` or `flat` (a file root); `text` is refused.
    pub method: ContentAddressMethod,
    /// The content address's hash algorithm.
    pub algo: HashAlgo,
    /// The tree's root.
    pub root: Node,
    /// The path's references (each must be valid).
    pub references: BTreeSet<StorePath>,
}

/// What `TreesAdd` did with one [`TreeAddRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeAddResult {
    /// The path is valid (added now, or already).
    Valid {
        /// The store path, computed by the daemon.
        path: StorePath,
        /// Its narHash (SHA-256), computed by the daemon.
        nar_hash: [u8; 32],
        /// Its narSize.
        nar_size: u64,
    },
    /// These objects of the tree are not in the store: push them and ask
    /// again.
    Missing(Vec<ObjectKey>),
    /// The path was not added.
    Failed(String),
}

fn method_tag(m: ContentAddressMethod) -> Option<u64> {
    match m {
        ContentAddressMethod::NixArchive => Some(0),
        ContentAddressMethod::Git => Some(1),
        ContentAddressMethod::Flat => Some(2),
        ContentAddressMethod::Text => None,
    }
}

/// The `TreesAdd` request body. Fails for the `text` method.
pub fn encode_add(reqs: &[TreeAddRequest]) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    w.u64(reqs.len() as u64);
    for r in reqs {
        let tag = method_tag(r.method).ok_or_else(|| bad("the text method"))?;
        w.bytes(r.name.as_bytes())
            .u64(tag)
            .bytes(r.algo.to_string().as_bytes());
        encode_node(&mut w, &r.root);
        w.paths(r.references.iter());
    }
    Ok(w.finish())
}

/// Parses a `TreesAdd` request body.
pub fn decode_add(b: &[u8]) -> Result<Vec<TreeAddRequest>> {
    let mut r = Reader::new(b);
    let n = r.u64()?;
    if n > MAX_TREES_ADD as u64 {
        return Err(bad("too many requests"));
    }
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let name = std::str::from_utf8(r.bytes()?)
            .map_err(|_| bad("name"))?
            .to_owned();
        let method = match r.u64()? {
            0 => ContentAddressMethod::NixArchive,
            1 => ContentAddressMethod::Git,
            2 => ContentAddressMethod::Flat,
            _ => return Err(bad("method")),
        };
        let algo = std::str::from_utf8(r.bytes()?)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| bad("hash algorithm"))?;
        let root = decode_node(&mut r)?;
        let references = r.paths()?.into_iter().collect();
        out.push(TreeAddRequest {
            name,
            method,
            algo,
            root,
            references,
        });
    }
    r.end()?;
    Ok(out)
}

/// The `TreesAdd` response body.
pub fn encode_added(results: &[TreeAddResult]) -> Vec<u8> {
    let mut w = Writer::new();
    for r in results {
        match r {
            TreeAddResult::Valid {
                path,
                nar_hash,
                nar_size,
            } => {
                w.u64(0).path(path).raw(nar_hash).u64(*nar_size);
            }
            TreeAddResult::Missing(keys) => {
                w.u64(1).keys(keys);
            }
            TreeAddResult::Failed(msg) => {
                w.u64(2).bytes(msg.as_bytes());
            }
        }
    }
    w.finish()
}

/// Parses a `TreesAdd` response for `n` requests.
pub fn decode_added(b: &[u8], n: usize) -> Result<Vec<TreeAddResult>> {
    let mut r = Reader::new(b);
    let mut out = Vec::with_capacity(n.min(MAX_TREES_ADD));
    for _ in 0..n {
        out.push(match r.u64()? {
            0 => TreeAddResult::Valid {
                path: r.path()?,
                nar_hash: digest32(&mut r)?,
                nar_size: r.u64()?,
            },
            1 => TreeAddResult::Missing(r.keys()?),
            2 => TreeAddResult::Failed(String::from_utf8_lossy(r.bytes()?).into_owned()),
            _ => return Err(bad("result tag")),
        });
    }
    r.end()?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Client side
// ---------------------------------------------------------------------------

/// Where a file's bytes are, for the objects the daemon turns out to lack.
#[derive(Debug, Clone)]
pub enum FileSource {
    /// In memory.
    Bytes(Arc<[u8]>),
    /// A file to read (again) when needed.
    Path(PathBuf),
}

impl FileSource {
    fn read_range(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        match self {
            FileSource::Bytes(b) => {
                let start = usize::try_from(offset).map_err(io::Error::other)?;
                b.get(start..start + len)
                    .map(<[u8]>::to_vec)
                    .ok_or_else(|| io::Error::other("range outside the file"))
            }
            FileSource::Path(p) => {
                let f = File::open(p)?;
                let mut buf = vec![0u8; len];
                f.read_exact_at(&mut buf, offset)?;
                Ok(buf)
            }
        }
    }
}

#[derive(Debug, Clone)]
struct LocalFile {
    size: u64,
    index: Option<BlobIndex>,
    source: FileSource,
}

/// The blob digest and (for a file over `CHUNK_THRESHOLD`) the blob index
/// of `contents`.
pub fn hash_file(contents: &[u8]) -> (BlobDigest, Option<BlobIndex>) {
    match BlobIndex::from_contents(contents) {
        Some((d, index)) => (d, Some(index)),
        None => (BlobDigest::of(contents), None),
    }
}

/// A tree on the client, described by its objects: what [`upload_tree`]
/// offers and, for the objects the daemon lacks, encodes. Built bottom-up
/// ([`file`](Self::file), [`directory`](Self::directory)).
#[derive(Debug, Default, Clone)]
pub struct LocalTree {
    dirs: HashMap<DirectoryDigest, Directory>,
    files: HashMap<BlobDigest, LocalFile>,
    /// Chunks of chunked files: their blob, offset and length.
    chunks: HashMap<ChunkDigest, (BlobDigest, u64, u32)>,
}

impl LocalTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a file hashed with [`hash_file`]; returns its node.
    pub fn file(
        &mut self,
        digest: BlobDigest,
        size: u64,
        index: Option<BlobIndex>,
        executable: bool,
        source: FileSource,
    ) -> Node {
        if let Some(ix) = &index {
            let mut off = 0u64;
            for c in ix.chunks() {
                self.chunks.entry(c.digest).or_insert((digest, off, c.len));
                off += u64::from(c.len);
            }
        }
        self.files.entry(digest).or_insert(LocalFile {
            size,
            index,
            source,
        });
        Node::File {
            digest,
            size,
            executable,
        }
    }

    /// Adds a file held in memory; returns its node.
    pub fn file_bytes(&mut self, contents: impl Into<Arc<[u8]>>, executable: bool) -> Node {
        let contents: Arc<[u8]> = contents.into();
        let (digest, index) = hash_file(&contents);
        let size = contents.len() as u64;
        self.file(digest, size, index, executable, FileSource::Bytes(contents))
    }

    /// Adds a directory whose children were added already; returns its
    /// node.
    pub fn directory(&mut self, dir: Directory) -> Node {
        let node = dir.as_node();
        if let Node::Directory { digest, .. } = &node {
            self.dirs.entry(*digest).or_insert(dir);
        }
        node
    }

    /// Directories, files and chunks held.
    pub fn counts(&self) -> (usize, usize, usize) {
        (self.dirs.len(), self.files.len(), self.chunks.len())
    }

    /// The keys an object refers to (a directory's children, a blob
    /// index's chunks).
    fn children(&self, k: &ObjectKey) -> Vec<ObjectKey> {
        let d = digest_of(k);
        match k[0] {
            x if x == ObjectKind::Directory as u8 => self
                .dirs
                .get(&DirectoryDigest::from_bytes(d))
                .map(|dir| dir.iter().filter_map(|(_, n)| node_key(n)).collect())
                .unwrap_or_default(),
            x if x == ObjectKind::BlobIndex as u8 => self
                .files
                .get(&BlobDigest::from_bytes(d))
                .and_then(|f| f.index.as_ref())
                .map(|ix| {
                    ix.chunks()
                        .iter()
                        .map(|c| key(ObjectKind::Chunk, &c.digest.digest()))
                        .collect()
                })
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    /// The `EKOB` record of the object `k` (`FORMATS.md` §2.2), zstd at
    /// the store's level.
    pub fn record(&self, k: &ObjectKey) -> io::Result<Vec<u8>> {
        let d = digest_of(k);
        let unknown = || io::Error::other("the tree has no such object");
        let (kind, raw) = match k[0] {
            x if x == ObjectKind::Directory as u8 => {
                let dir = self
                    .dirs
                    .get(&DirectoryDigest::from_bytes(d))
                    .ok_or_else(unknown)?;
                (ObjectKind::Directory, dir.encode())
            }
            x if x == ObjectKind::BlobIndex as u8 => {
                let f = self
                    .files
                    .get(&BlobDigest::from_bytes(d))
                    .ok_or_else(unknown)?;
                let ix = f.index.as_ref().ok_or_else(unknown)?;
                (ObjectKind::BlobIndex, ix.encode())
            }
            x if x == ObjectKind::Chunk as u8 => {
                let raw = match self.chunks.get(&ChunkDigest::from_bytes(d)) {
                    Some((blob, off, len)) => {
                        let f = self.files.get(blob).ok_or_else(unknown)?;
                        f.source.read_range(*off, *len as usize)?
                    }
                    None => {
                        let f = self
                            .files
                            .get(&BlobDigest::from_bytes(d))
                            .filter(|f| f.index.is_none())
                            .ok_or_else(unknown)?;
                        f.source.read_range(0, f.size as usize)?
                    }
                };
                (ObjectKind::Chunk, raw)
            }
            _ => return Err(unknown()),
        };
        prepare_record(kind, ekacas::Digest::from_bytes(d), &raw)
            .map(|r| r.bytes)
            .map_err(io::Error::other)
    }
}

fn digest_of(k: &ObjectKey) -> [u8; 32] {
    let mut d = [0u8; 32];
    d.copy_from_slice(&k[1..]);
    d
}

/// Encodes the records of some keys; [`LocalTree`] does it one at a time,
/// a caller may do it in parallel.
pub trait RecordSource: Send + Sync {
    fn records(&self, keys: &[ObjectKey]) -> io::Result<Vec<Vec<u8>>>;
}

impl RecordSource for LocalTree {
    fn records(&self, keys: &[ObjectKey]) -> io::Result<Vec<Vec<u8>>> {
        keys.iter().map(|k| self.record(k)).collect()
    }
}

/// What [`upload_tree`] sent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UploadStats {
    /// `TreesMissing` round trips.
    pub rounds: u64,
    /// Keys asked about.
    pub keys_asked: u64,
    /// Objects pushed.
    pub objects_sent: u64,
    /// Of those, directories (the manifest part).
    pub dirs_sent: u64,
    /// Record bytes pushed (stored lengths, as on the wire).
    pub record_bytes: u64,
    /// Request body bytes of every call (keys, records, `TreesAdd`).
    pub request_bytes: u64,
    /// `TreesAdd` calls.
    pub adds: u64,
}

/// A `TreesPush` body: record-stream entries, [`PUSH_PIECE`] at a time.
struct PushBody<'a> {
    keys: &'a [ObjectKey],
    at: usize,
    src: &'a dyn RecordSource,
    stats: &'a mut UploadStats,
}

impl crate::cas::BodySource for PushBody<'_> {
    fn next_chunk(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = io::Result<Option<Vec<u8>>>> + Send + '_>> {
        Box::pin(async move {
            if self.at >= self.keys.len() {
                return Ok(None);
            }
            // About PUSH_PIECE bytes of raw content per piece (chunks are at
            // most 64 KiB), encoded by the source (possibly in parallel).
            let end = (self.at + PUSH_PIECE / (16 << 10)).min(self.keys.len());
            let recs = self.src.records(&self.keys[self.at..end])?;
            let mut out = Vec::new();
            for (k, r) in self.keys[self.at..end].iter().zip(&recs) {
                encode_record_entry(&mut out, r);
                self.stats.objects_sent += 1;
                self.stats.record_bytes += r.len() as u64;
                if k[0] == ObjectKind::Directory as u8 {
                    self.stats.dirs_sent += 1;
                }
            }
            self.stats.request_bytes += out.len() as u64;
            self.at = end;
            Ok(Some(out))
        })
    }
}

impl<R, W> WorkerClient<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    /// `TreesMissing`: which of `keys` the daemon lacks.
    pub async fn trees_missing(&mut self, keys: &[ObjectKey]) -> ClientResult<Vec<ObjectKey>> {
        let mut w = Writer::new();
        w.keys(keys);
        let b = self
            .private_call(Op::TreesMissing, &w.finish(), MAX_RESPONSE)
            .await?;
        let mut r = Reader::new(&b);
        let out = r.keys().map_err(ClientError::Wire)?;
        r.end().map_err(ClientError::Wire)?;
        Ok(out)
    }

    /// `TreesAdd`.
    pub async fn trees_add(&mut self, reqs: &[TreeAddRequest]) -> ClientResult<Vec<TreeAddResult>> {
        let body = encode_add(reqs).map_err(ClientError::Wire)?;
        let b = self.private_call(Op::TreesAdd, &body, MAX_RESPONSE).await?;
        decode_added(&b, reqs.len()).map_err(ClientError::Wire)
    }

    async fn trees_push(
        &mut self,
        keys: &[ObjectKey],
        src: &dyn RecordSource,
        stats: &mut UploadStats,
    ) -> ClientResult<PushSummary> {
        let mut body = PushBody {
            keys,
            at: 0,
            src,
            stats,
        };
        let b = self
            .private_call_streamed(Op::TreesPush, &mut body, MAX_RESPONSE)
            .await?;
        PushSummary::decode(&b).map_err(ClientError::Wire)
    }
}

/// Uploads one tree ([module docs](self)): asks level by level what the
/// daemon lacks, pushes that, and adds `req` (whose root must be `tree`'s).
/// Returns the daemon's answer and what was sent.
pub async fn upload_tree<R, W>(
    client: &mut WorkerClient<R, W>,
    tree: &LocalTree,
    src: &dyn RecordSource,
    req: TreeAddRequest,
) -> ClientResult<(TreeAddResult, UploadStats)>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let mut stats = UploadStats::default();
    let mut asked: HashSet<ObjectKey> = HashSet::new();
    let mut send: Vec<ObjectKey> = Vec::new();
    let mut frontier: Vec<ObjectKey> = node_key(&req.root).into_iter().collect();
    asked.extend(frontier.iter().copied());
    while !frontier.is_empty() {
        let mut next = Vec::new();
        for part in frontier.chunks(MAX_MISSING_KEYS) {
            stats.rounds += 1;
            stats.keys_asked += part.len() as u64;
            stats.request_bytes += 8 + 33 * part.len() as u64;
            for k in client.trees_missing(part).await? {
                for c in tree.children(&k) {
                    if asked.insert(c) {
                        next.push(c);
                    }
                }
                send.push(k);
            }
        }
        frontier = next;
    }
    let mut result = TreeAddResult::Failed("no attempt".into());
    for attempt in 0..3 {
        if !send.is_empty() {
            let sum = client.trees_push(&send, src, &mut stats).await?;
            if sum.rejected > 0 {
                return Ok((
                    TreeAddResult::Failed(format!(
                        "the daemon rejected {} pushed objects",
                        sum.rejected
                    )),
                    stats,
                ));
            }
        }
        let body_len = encode_add(std::slice::from_ref(&req))
            .map(|b| b.len() as u64)
            .unwrap_or(0);
        stats.request_bytes += body_len;
        stats.adds += 1;
        let mut r = client.trees_add(std::slice::from_ref(&req)).await?;
        result = r.pop().ok_or_else(|| {
            ClientError::Wire(WireError::NotSupported("empty TreesAdd response".into()))
        })?;
        match &result {
            TreeAddResult::Missing(keys) if attempt < 2 => send = keys.clone(),
            _ => break,
        }
    }
    Ok((result, stats))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use ekacas::Name;

    fn sample_tree() -> (LocalTree, Node) {
        let mut t = LocalTree::new();
        let big: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 13) as u8).collect();
        let mut d = Directory::new();
        d.insert(
            Name::new("a").unwrap(),
            t.file_bytes(b"hello".to_vec(), false),
        )
        .unwrap();
        d.insert(Name::new("big").unwrap(), t.file_bytes(big, true))
            .unwrap();
        d.insert(
            Name::new("l").unwrap(),
            Node::Symlink {
                target: SymlinkTarget::new(b"a".to_vec()).unwrap(),
            },
        )
        .unwrap();
        let root = t.directory(d);
        (t, root)
    }

    #[test]
    fn add_round_trips() {
        let (_, root) = sample_tree();
        let reqs = vec![
            TreeAddRequest {
                name: "source".into(),
                method: ContentAddressMethod::NixArchive,
                algo: HashAlgo::Sha256,
                root: root.clone(),
                references: BTreeSet::new(),
            },
            TreeAddRequest {
                name: "l".into(),
                method: ContentAddressMethod::Git,
                algo: HashAlgo::Sha1,
                root: Node::Symlink {
                    target: SymlinkTarget::new(b"x/y".to_vec()).unwrap(),
                },
                references: [StorePath::from_base_name(
                    "7rjj86a15146cq1d3qy068lml7n8ykzm-hello-2.12.1",
                )
                .unwrap()]
                .into(),
            },
        ];
        let b = encode_add(&reqs).unwrap();
        assert_eq!(decode_add(&b).unwrap(), reqs);
        assert!(decode_add(&b[..b.len() - 1]).is_err());
        let mut text = reqs[0].clone();
        text.method = ContentAddressMethod::Text;
        assert!(encode_add(&[text]).is_err());

        let results = vec![
            TreeAddResult::Valid {
                path: reqs[1].references.first().unwrap().clone(),
                nar_hash: [7; 32],
                nar_size: 42,
            },
            TreeAddResult::Missing(vec![[2; 33]]),
            TreeAddResult::Failed("no".into()),
        ];
        let b = encode_added(&results);
        assert_eq!(decode_added(&b, 3).unwrap(), results);
        assert!(decode_added(&b, 4).is_err());
    }

    #[test]
    fn records_verify_and_children_walk() {
        let (t, root) = sample_tree();
        let rk = node_key(&root).unwrap();
        let kids = t.children(&rk);
        assert_eq!(kids.len(), 2, "symlinks have no object");
        let mut all = vec![rk];
        for k in &kids {
            all.push(*k);
            all.extend(t.children(k));
        }
        // a, big's index, its chunks, and the root.
        assert!(all.len() > 4);
        for k in &all {
            let rec = t.record(k).unwrap();
            crate::cas::verify_record(&rec, k).unwrap();
        }
        assert!(t.record(&[1; 33]).is_err());
    }
}
