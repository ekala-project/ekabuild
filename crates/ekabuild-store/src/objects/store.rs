//! [`ObjectStore`]: put/get of typed objects, streaming file ingest and
//! verified read-back, over [`Packs`] and an [`ObjectIndex`].

use std::collections::HashMap;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use ekacas::blob::{BlobChunk, ChunkReaderError, chunk_reader};
use ekacas::chunking::CHUNK_MAX;
use ekacas::{
    BlobDigest, BlobIndex, BlobVerifier, ChunkDigest, Digest, Directory, DirectoryDigest, Node,
};
use parking_lot::RwLock;

use super::codec;
use super::format::{EncodedRecord, encode_record};
use super::pack::{PACK_TARGET_SIZE, Packs};
use super::{ObjectEntry, ObjectError, ObjectIndex, ObjectKey, ObjectKind, ObjectLocation};

/// What [`ObjectStore::put_file`] stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredFile {
    /// BLAKE3 of the whole content.
    pub digest: BlobDigest,
    /// Content size.
    pub size: u64,
    /// Number of chunks (1 for a file of at most `CHUNK_THRESHOLD` bytes).
    pub chunks: usize,
    /// Objects newly written (chunks plus the blob index); 0 if the file was
    /// already stored.
    pub new_objects: usize,
    /// Pack bytes newly written for this file.
    pub new_bytes: u64,
}

impl StoredFile {
    /// The [`Node::File`] for this content.
    pub fn node(&self, executable: bool) -> Node {
        Node::File {
            digest: self.digest,
            size: self.size,
            executable,
        }
    }
}

/// Tunables for [`ObjectStore::open_with`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoreOptions {
    /// Pack rotation size; default [`PACK_TARGET_SIZE`] (256 MiB). Smaller
    /// values are for tests.
    pub pack_target_size: u64,
    /// Power-loss test hook: keep a durable-extent note per pack
    /// (`pack-<id>.durable`) in this directory, updated before every
    /// fdatasync (see [`ekabuild_db::sync_note`]).
    pub sync_log: Option<std::path::PathBuf>,
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            pack_target_size: PACK_TARGET_SIZE,
            sync_log: None,
        }
    }
}

impl StoreOptions {
    /// Sets the pack rotation size.
    pub fn with_pack_target_size(mut self, size: u64) -> Self {
        self.pack_target_size = size;
        self
    }

    /// Sets (or clears) the power-loss test hook directory.
    pub fn with_sync_log(mut self, dir: Option<std::path::PathBuf>) -> Self {
        self.sync_log = dir;
        self
    }
}

/// The CAS object store: typed objects in packs, located through an
/// [`ObjectIndex`]. See the [module docs](super) for formats and the crash
/// ordering contract.
///
/// It is `Send + Sync`: share it by reference or `Arc`. Reads never block on
/// each other; writes serialise only for the append itself.
#[derive(Debug)]
pub struct ObjectStore {
    packs: Packs,
    index: Arc<dyn ObjectIndex>,
    /// Written but not yet committed to the index.
    pending: RwLock<HashMap<ObjectKey, ObjectLocation>>,
    /// Bumped by every [`mark_committed`](Self::mark_committed), i.e. every
    /// time objects may have entered the index.
    generation: AtomicU64,
}

impl ObjectStore {
    /// Opens the store with packs under `<cas_dir>/packs`, creating the
    /// directories if needed.
    pub fn open(cas_dir: &Path, index: Arc<dyn ObjectIndex>) -> Result<Self, ObjectError> {
        Self::open_with(cas_dir, index, StoreOptions::default())
    }

    /// [`open`](Self::open) with explicit options.
    pub fn open_with(
        cas_dir: &Path,
        index: Arc<dyn ObjectIndex>,
        options: StoreOptions,
    ) -> Result<Self, ObjectError> {
        Ok(Self {
            packs: Packs::open(
                &cas_dir.join("packs"),
                options.pack_target_size,
                options.sync_log,
            )?,
            index,
            pending: RwLock::new(HashMap::new()),
            generation: AtomicU64::new(0),
        })
    }

    /// The pack directory.
    pub fn packs_dir(&self) -> &Path {
        self.packs.dir()
    }

    /// The object index.
    pub fn index(&self) -> &Arc<dyn ObjectIndex> {
        &self.index
    }

    fn locate(&self, key: &ObjectKey) -> Result<Option<ObjectLocation>, ObjectError> {
        if let Some(loc) = self.pending.read().get(key) {
            return Ok(Some(*loc));
        }
        Ok(self.index.lookup(key)?)
    }

    /// Whether `(kind, digest)` is stored (committed or pending).
    pub fn contains(&self, digest: Digest, kind: ObjectKind) -> Result<bool, ObjectError> {
        Ok(self.locate(&ObjectKey { kind, digest })?.is_some())
    }

    /// Stores `raw` under `(kind, digest)` unless it exists. Returns the
    /// record bytes written, or `None` if it already existed. The caller
    /// vouches that `digest` is right for `raw`. If `track` is given, the
    /// key is added to it unless the object is already committed.
    fn put_raw(
        &self,
        kind: ObjectKind,
        digest: Digest,
        raw: &[u8],
        track: Option<&mut CommitSet>,
    ) -> Result<Option<u64>, ObjectError> {
        let key = ObjectKey { kind, digest };
        match self.precheck(&key)? {
            Precheck::Pending => {
                if let Some(t) = track {
                    t.keys.push(key);
                }
                Ok(None)
            }
            Precheck::Committed => Ok(None),
            Precheck::Absent { .. } => {
                let rec = prepare_record(kind, digest, raw)?;
                self.append_new(key, &rec, track)
            }
        }
    }

    /// The dedup check that precedes writing an object: pending, committed,
    /// or absent (as of [`generation`](Self::generation) `generation`).
    pub(crate) fn precheck(&self, key: &ObjectKey) -> Result<Precheck, ObjectError> {
        let generation = self.generation.load(AtomicOrdering::Acquire);
        if self.pending.read().contains_key(key) {
            return Ok(Precheck::Pending);
        }
        if self.index.lookup(key)?.is_some() {
            return Ok(Precheck::Committed);
        }
        Ok(Precheck::Absent { generation })
    }

    /// Finishes a write whose [`precheck`](Self::precheck) said
    /// `Absent { generation }` and whose record was prepared elsewhere (the
    /// parallel ingest pipeline): redoes the dedup check *now*, exactly as
    /// [`put_raw`](Self::put_raw) would at this point, and appends `rec` if
    /// the object is still absent. The index is only consulted again if a
    /// commit happened since the precheck (objects enter the index only
    /// through [`mark_committed`](Self::mark_committed)'s callers, which
    /// bump the generation).
    pub(crate) fn apply_prepared(
        &self,
        key: ObjectKey,
        generation: u64,
        rec: &EncodedRecord,
        track: Option<&mut CommitSet>,
    ) -> Result<Option<u64>, ObjectError> {
        if self.pending.read().contains_key(&key) {
            if let Some(t) = track {
                t.keys.push(key);
            }
            return Ok(None);
        }
        if self.generation.load(AtomicOrdering::Acquire) != generation
            && self.index.lookup(&key)?.is_some()
        {
            return Ok(None);
        }
        self.append_new(key, rec, track)
    }

    /// Finishes a write whose [`precheck`](Self::precheck) found the object
    /// already stored (or that repeats an earlier write of the same
    /// pipeline): like [`put_raw`](Self::put_raw) at this point, tracks the
    /// key if it is still pending. (An object leaves the pending set only by
    /// being committed, so if it is not pending now it is in the index.)
    pub(crate) fn apply_existing(&self, key: ObjectKey, track: Option<&mut CommitSet>) {
        if let Some(t) = track
            && self.pending.read().contains_key(&key)
        {
            t.keys.push(key);
        }
    }

    /// [`put_raw`](Self::put_raw), tracked.
    pub(crate) fn put_raw_tracked(
        &self,
        kind: ObjectKind,
        digest: Digest,
        raw: &[u8],
        track: &mut CommitSet,
    ) -> Result<Option<u64>, ObjectError> {
        self.put_raw(kind, digest, raw, Some(track))
    }

    /// Appends a prepared record for `key` (checked absent by the caller),
    /// unless a concurrent writer appended it meanwhile.
    fn append_new(
        &self,
        key: ObjectKey,
        rec: &EncodedRecord,
        track: Option<&mut CommitSet>,
    ) -> Result<Option<u64>, ObjectError> {
        let mut writer = self.packs.writer();
        if let Some(t) = track {
            t.keys.push(key);
        }
        // Re-check under the writer lock: a concurrent ingest of the same
        // content may have just written it.
        if self.pending.read().contains_key(&key) {
            return Ok(None);
        }
        let loc = writer.append(rec)?;
        self.pending.write().insert(key, loc);
        Ok(Some(rec.bytes.len() as u64))
    }

    /// Stores a chunk (at most `CHUNK_MAX` bytes). Returns its digest and
    /// whether it was newly written.
    pub fn put_chunk(&self, bytes: &[u8]) -> Result<(ChunkDigest, bool), ObjectError> {
        if bytes.len() > CHUNK_MAX as usize {
            return Err(ObjectError::TooLarge {
                kind: ObjectKind::Chunk,
                len: bytes.len() as u64,
            });
        }
        let digest = ChunkDigest::of(bytes);
        let new = self
            .put_raw(ObjectKind::Chunk, digest.digest(), bytes, None)?
            .is_some();
        Ok((digest, new))
    }

    /// Stores a directory's `directory.v1` encoding. Returns its digest and
    /// whether it was newly written.
    pub fn put_directory(&self, dir: &Directory) -> Result<(DirectoryDigest, bool), ObjectError> {
        self.put_directory_impl(dir, None)
    }

    /// [`put_directory`](Self::put_directory), adding the directory to
    /// `set` unless it is already committed.
    pub fn put_directory_tracked(
        &self,
        dir: &Directory,
        set: &mut CommitSet,
    ) -> Result<(DirectoryDigest, bool), ObjectError> {
        self.put_directory_impl(dir, Some(set))
    }

    /// [`put_directory_tracked`](Self::put_directory_tracked), returning the
    /// record bytes written (`None` if it already existed).
    pub(crate) fn put_directory_counted(
        &self,
        dir: &Directory,
        set: &mut CommitSet,
    ) -> Result<(DirectoryDigest, Option<u64>), ObjectError> {
        let bytes = dir.encode();
        let digest = DirectoryDigest::new(Digest::of(&bytes));
        let n = self.put_raw(ObjectKind::Directory, digest.digest(), &bytes, Some(set))?;
        Ok((digest, n))
    }

    fn put_directory_impl(
        &self,
        dir: &Directory,
        set: Option<&mut CommitSet>,
    ) -> Result<(DirectoryDigest, bool), ObjectError> {
        let bytes = dir.encode();
        let digest = DirectoryDigest::new(Digest::of(&bytes));
        let new = self
            .put_raw(ObjectKind::Directory, digest.digest(), &bytes, set)?
            .is_some();
        Ok((digest, new))
    }

    /// Stores the `blob.v1` index of blob `digest`. Every listed chunk must
    /// already be stored. The caller vouches that the chunks make up a blob
    /// with this digest ([`put_file`](Self::put_file) is the checked path);
    /// [`read_file`](Self::read_file) verifies it on every read. Returns
    /// whether it was newly written.
    pub fn put_blob_index(
        &self,
        digest: BlobDigest,
        index: &BlobIndex,
    ) -> Result<bool, ObjectError> {
        for c in index.chunks() {
            if !self.contains(c.digest.digest(), ObjectKind::Chunk)? {
                return Err(ObjectError::NotFound {
                    kind: ObjectKind::Chunk,
                    digest: c.digest.digest(),
                });
            }
        }
        Ok(self
            .put_raw(
                ObjectKind::BlobIndex,
                digest.digest(),
                &index.encode(),
                None,
            )?
            .is_some())
    }

    /// Reads and verifies object `(kind, digest)`, returning its raw bytes.
    pub fn get(&self, digest: Digest, kind: ObjectKind) -> Result<Vec<u8>, ObjectError> {
        let loc = self
            .locate(&ObjectKey { kind, digest })?
            .ok_or(ObjectError::NotFound { kind, digest })?;
        self.packs.read(kind, digest, &loc)
    }

    /// Reads, verifies and decodes a directory.
    pub fn get_directory(&self, digest: DirectoryDigest) -> Result<Directory, ObjectError> {
        let bytes = self.get(digest.digest(), ObjectKind::Directory)?;
        Directory::decode(&bytes).map_err(|e| ObjectError::Invalid {
            kind: ObjectKind::Directory,
            digest: digest.digest(),
            reason: e.to_string(),
        })
    }

    /// Reads and decodes the blob index stored under `digest`. Its
    /// correctness is only proven by reading the file
    /// ([`read_file`](Self::read_file)).
    pub fn get_blob_index(&self, digest: BlobDigest) -> Result<BlobIndex, ObjectError> {
        let bytes = self.get(digest.digest(), ObjectKind::BlobIndex)?;
        BlobIndex::decode(&bytes).map_err(|e| ObjectError::Invalid {
            kind: ObjectKind::BlobIndex,
            digest: digest.digest(),
            reason: e.to_string(),
        })
    }

    /// Ingests exactly `size` bytes of file content from `reader`.
    ///
    /// Streams the content once: it is cut with the frozen FastCDC
    /// parameters when larger than `CHUNK_THRESHOLD`, while the whole-file
    /// BLAKE3 is computed in the same pass. New chunks and the blob index
    /// are written; existing ones are not. Memory use is bounded (a 1 MiB
    /// window). Fails if the reader yields a different number of bytes.
    ///
    /// The objects are pending until committed (see the
    /// [module docs](super)).
    pub fn put_file<R: Read>(&self, reader: R, size: u64) -> Result<StoredFile, ObjectError> {
        self.put_file_impl(reader, size, None)
    }

    /// [`put_file`](Self::put_file), adding every object the file needs
    /// (its chunks and blob index) that is not yet committed to `set`,
    /// whether this call wrote it or a concurrent one did.
    pub fn put_file_tracked<R: Read>(
        &self,
        reader: R,
        size: u64,
        set: &mut CommitSet,
    ) -> Result<StoredFile, ObjectError> {
        self.put_file_impl(reader, size, Some(set))
    }

    fn put_file_impl<R: Read>(
        &self,
        reader: R,
        size: u64,
        mut set: Option<&mut CommitSet>,
    ) -> Result<StoredFile, ObjectError> {
        let mut new_objects = 0usize;
        let mut new_bytes = 0u64;
        let mut chunks = 0usize;
        let blob = chunk_reader(reader, size, |digest, bytes| {
            chunks += 1;
            if let Some(n) = self.put_raw(
                ObjectKind::Chunk,
                digest.digest(),
                bytes,
                set.as_deref_mut(),
            )? {
                new_objects += 1;
                new_bytes += n;
            }
            Ok::<(), ObjectError>(())
        })
        .map_err(|e| match e {
            ChunkReaderError::Sink(e) => e,
            other => ObjectError::Input(other.to_string()),
        })?;
        if let Some(index) = &blob.index
            && let Some(n) = self.put_raw(
                ObjectKind::BlobIndex,
                blob.digest.digest(),
                &index.encode(),
                set,
            )?
        {
            new_objects += 1;
            new_bytes += n;
        }
        Ok(StoredFile {
            digest: blob.digest,
            size: blob.size,
            chunks,
            new_objects,
            new_bytes,
        })
    }

    /// Opens blob `digest` for reading.
    ///
    /// Every chunk is verified as it is read, and for a chunked file the
    /// whole content is re-hashed and compared with `digest` at the end:
    /// the reader returns an [`io::ErrorKind::InvalidData`] error instead of
    /// end-of-file if it does not match. Treat the content as valid only
    /// after reading to a clean EOF.
    pub fn read_file(&self, digest: BlobDigest) -> Result<FileReader<'_>, ObjectError> {
        let d = digest.digest();
        if let Some(loc) = self.locate(&ObjectKey {
            kind: ObjectKind::Chunk,
            digest: d,
        })? {
            return Ok(FileReader {
                store: self,
                size: u64::from(loc.raw_len),
                chunks: vec![BlobChunk {
                    digest: ChunkDigest::new(d),
                    len: loc.raw_len,
                }],
                next: 0,
                buf: Vec::new(),
                pos: 0,
                // A single chunk is verified against `digest` by `get`.
                verifier: None,
            });
        }
        let index = self.get_blob_index(digest)?;
        Ok(FileReader {
            store: self,
            size: index.total_size(),
            verifier: Some(BlobVerifier::new(digest, Some(index.total_size()))),
            chunks: index.chunks().to_vec(),
            next: 0,
            buf: Vec::new(),
            pos: 0,
        })
    }

    /// Makes every object written so far durable (see the ordering
    /// contract in the [module docs](super)).
    pub fn sync(&self) -> Result<(), ObjectError> {
        self.packs.sync()
    }

    /// The active pack's id and how much of it is durable, if any of it
    /// is. For diagnostics and crash tests: records of that pack below this
    /// length survive power loss.
    pub fn synced_extent(&self) -> Option<(u32, u64)> {
        self.packs.writer().synced_extent()
    }

    /// Number of objects written but not yet committed.
    pub fn pending_len(&self) -> usize {
        self.pending.read().len()
    }

    /// Steps 1–2 of a commit: snapshots the pending objects, then
    /// [`sync`](Self::sync)s. The returned rows are durable in the packs and
    /// may now be committed to the index (for example inside the caller's
    /// own transaction), followed by [`mark_committed`](Self::mark_committed).
    pub fn prepare_commit(&self) -> Result<Vec<ObjectEntry>, ObjectError> {
        let entries: Vec<ObjectEntry> = self
            .pending
            .read()
            .iter()
            .map(|(k, l)| ObjectEntry {
                kind: k.kind,
                digest: k.digest,
                location: *l,
            })
            .collect();
        self.sync()?;
        Ok(entries)
    }

    /// Steps 1–2 of a commit for the objects in `set` only: the entries of
    /// those still pending, after a [`sync`](Self::sync). Commit them (with
    /// the rows that reference them, in one transaction), then call
    /// [`mark_committed`](Self::mark_committed).
    ///
    /// Unlike [`prepare_commit`](Self::prepare_commit) this does not pick up
    /// objects of unrelated concurrent ingests, so concurrent committers
    /// don't insert each other's rows; and because `set` holds every
    /// uncommitted object the caller depends on, the caller's transaction
    /// is self-contained even if a concurrent one fails.
    pub fn prepare_commit_set(&self, set: &CommitSet) -> Result<Vec<ObjectEntry>, ObjectError> {
        let entries: Vec<ObjectEntry> = {
            let pending = self.pending.read();
            let mut seen = std::collections::HashSet::with_capacity(set.keys.len());
            set.keys
                .iter()
                .filter(|k| seen.insert(**k))
                .filter_map(|k| {
                    pending.get(k).map(|l| ObjectEntry {
                        kind: k.kind,
                        digest: k.digest,
                        location: *l,
                    })
                })
                .collect()
        };
        self.sync()?;
        Ok(entries)
    }

    /// Drops committed rows from the pending set. Call only after they are
    /// committed to the index.
    pub fn mark_committed(&self, entries: &[ObjectEntry]) {
        let mut pending = self.pending.write();
        self.generation.fetch_add(1, AtomicOrdering::AcqRel);
        for e in entries {
            if pending.get(&e.key()) == Some(&e.location) {
                pending.remove(&e.key());
            }
        }
    }

    /// Syncs and commits every pending object to the index. Returns the
    /// number of rows committed.
    pub fn commit(&self) -> Result<usize, ObjectError> {
        let entries = self.prepare_commit()?;
        if entries.is_empty() {
            return Ok(0);
        }
        self.index.insert_batch(&entries)?;
        self.mark_committed(&entries);
        Ok(entries.len())
    }
}

/// Compresses `raw` and encodes its pack record. Pure: the same inputs
/// always give the same bytes, on any thread.
pub(crate) fn prepare_record(
    kind: ObjectKind,
    digest: Digest,
    raw: &[u8],
) -> Result<EncodedRecord, ObjectError> {
    let too_large = || ObjectError::TooLarge {
        kind,
        len: raw.len() as u64,
    };
    let raw_len = u32::try_from(raw.len()).map_err(|_| too_large())?;
    let (codec, compressed) = codec::compress(raw).map_err(ObjectError::Compress)?;
    let stored = compressed.as_deref().unwrap_or(raw);
    let check = (kind == ObjectKind::BlobIndex).then(|| Digest::of(raw));
    encode_record(kind, digest, codec, raw_len, stored, check).ok_or_else(too_large)
}

/// The outcome of [`ObjectStore::precheck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Precheck {
    /// Written but not committed (by this or a concurrent ingest).
    Pending,
    /// In the index.
    Committed,
    /// Neither, as of commit generation `generation`.
    Absent {
        /// [`ObjectStore`]'s commit generation before the check.
        generation: u64,
    },
}

/// The uncommitted objects one ingest wrote or depends on
/// ([`ObjectStore::put_file_tracked`], [`ObjectStore::prepare_commit_set`]).
#[derive(Debug, Default, Clone)]
pub struct CommitSet {
    keys: Vec<ObjectKey>,
}

impl CommitSet {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of keys recorded (with repeats).
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether nothing was recorded.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// A verified streaming reader over a stored file ([`ObjectStore::read_file`]).
#[derive(Debug)]
pub struct FileReader<'a> {
    store: &'a ObjectStore,
    size: u64,
    chunks: Vec<BlobChunk>,
    next: usize,
    buf: Vec<u8>,
    pos: usize,
    /// Whole-content check for chunked files; cleared once it has passed.
    verifier: Option<BlobVerifier>,
}

impl FileReader<'_> {
    /// The file size.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Reads the whole file into memory, verified.
    pub fn read_all(mut self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(usize::try_from(self.size).unwrap_or(0));
        self.read_to_end(&mut out)?;
        Ok(out)
    }

    fn load_next(&mut self) -> io::Result<bool> {
        let Some(c) = self.chunks.get(self.next).copied() else {
            return Ok(false);
        };
        let data = self
            .store
            .get(c.digest.digest(), ObjectKind::Chunk)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if data.len() != c.len as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "chunk {} is {} bytes, blob index says {}",
                    c.digest,
                    data.len(),
                    c.len
                ),
            ));
        }
        if let Some(v) = &mut self.verifier {
            v.update(&data);
        }
        self.buf = data;
        self.pos = 0;
        self.next += 1;
        Ok(true)
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pos < self.buf.len() {
                let n = out.len().min(self.buf.len() - self.pos);
                out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if !self.load_next()? {
                // On failure the verifier is kept, so every later read
                // fails too instead of reporting a clean EOF.
                if let Some(v) = &self.verifier {
                    v.finish()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                }
                self.verifier = None;
                return Ok(0);
            }
        }
    }
}
