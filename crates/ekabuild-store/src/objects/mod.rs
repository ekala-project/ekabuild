//! The CAS object layer: append-only packs of zstd-compressed, self-verifying
//! objects, an [`ObjectIndex`] over them, and the [`ObjectStore`] façade.
//!
//! # Objects
//!
//! | Kind | Byte | Content | Stored under |
//! |---|---|---|---|
//! | [`ObjectKind::Chunk`] | 1 | file content, at most `CHUNK_MAX` bytes | `BLAKE3(content)` |
//! | [`ObjectKind::Directory`] | 2 | `directory.v1` | `BLAKE3(encoding)` |
//! | [`ObjectKind::BlobIndex`] | 3 | `blob.v1` ([`ekacas::blob`]) | the **blob** digest, `BLAKE3(whole file)` |
//!
//! A file of at most `CHUNK_THRESHOLD` bytes (the empty file included) is one
//! chunk, and its blob digest is its chunk digest. A larger file is its chunks
//! plus a blob index. Objects are keyed by `(kind, digest)`, so a chunk and a
//! directory with identical bytes are separate objects.
//!
//! # Pack files (frozen)
//!
//! `<cas>/packs/pack-<id>.ekp`, with `<id>` the decimal `u32` pack id padded
//! to 10 digits. A pack is a 16-byte header followed by records:
//!
//! ```text
//! pack header:  "EKBPACK1" | u32le pack_id | 4 zero bytes
//!
//! record:
//!   off  len
//!   0    4    magic "EKOB"
//!   4    1    kind (1 chunk, 2 directory, 3 blob-index)
//!   5    32   digest (the object key)
//!   37   1    codec (0 raw, 1 zstd)
//!   38   4    raw_len u32le     (decompressed length)
//!   42   4    stored_len u32le  (length of `data`; == raw_len when raw)
//!   46   32   check             (blob-index records only: BLAKE3(raw data))
//!   ..   stored_len  data
//! ```
//!
//! - Integers are little-endian. Records are not aligned or padded.
//! - zstd data is one frame at level 3 with the content size in the frame
//!   header and no zstd checksum. An object is stored raw when compression
//!   does not make it strictly smaller (and always when empty).
//! - **Verification on every read.** For chunks and directories,
//!   `BLAKE3(raw data)` must equal the digest. A blob index is stored under
//!   the blob digest, which is not the hash of the index bytes, so its record
//!   carries `check = BLAKE3(raw data)` to detect corruption at rest, and the
//!   data must decode as a strict `blob.v1`. The index's *correctness* (that
//!   its chunks really make up the blob) is verified by
//!   [`ObjectStore::read_file`], which re-hashes the concatenated chunks and
//!   compares with the blob digest at end of stream.
//! - A reader also checks that the record header matches its index entry
//!   (kind, digest, codec, lengths), so a torn or corrupt record reads as an
//!   error ([`ObjectError::Corrupt`]), never as wrong data.
//!
//! # Writing and crash ordering
//!
//! - One writer appends to the active pack (a `parking_lot` mutex guards the
//!   append; hashing and compression happen outside it, so distinct files can
//!   be ingested in parallel).
//! - Each process opens a **fresh** pack (max existing id + 1, created with
//!   `O_EXCL`) on its first write, so it never appends after a possibly torn
//!   tail. The active pack rotates once it would exceed
//!   [`PACK_TARGET_SIZE`] (256 MiB); the old pack is fdatasynced on rotation.
//! - Written objects are *pending* until committed to the index. The
//!   ordering contract is: **write, then [`ObjectStore::sync`]
//!   (fdatasync of the active pack, and an fsync of the packs directory when
//!   a pack was created), then commit index rows.**
//!   [`ObjectStore::prepare_commit`] does the first two steps and hands back
//!   the rows; [`ObjectStore::commit`] also inserts them into the index.
//!   Orphaned pack bytes (written, never committed) are allowed and are
//!   reclaimed by compaction.
//!
//! # Reclamation
//!
//! Packs are never modified in place. Compaction (`crate::compact`,
//! [`Store::compact_objects`](crate::Store::compact_objects)) copies the
//! records worth keeping out of mostly-dead packs into a new pack, fsyncs
//! it, moves their index rows in one durable transaction, and only then
//! unlinks the old packs. Readers hold a shared *gate* across each lookup
//! and pack read, which compaction takes exclusively while it commits, so
//! no read uses a location into an unlinked pack. Dedup hits on committed
//! objects are tracked while compaction runs, and ingests hold an
//! [`IngestLease`] from their first dedup check until their registration,
//! so an object an ingest is about to reference is never dropped.
//!
//! # Recovery
//!
//! [`scan_pack`] / [`rebuild_index`] re-derive the index from the packs:
//! every record that parses and verifies is indexed (first occurrence wins).
//! A torn tail is reported and ignored; a corrupt record in the middle of a
//! pack is skipped by resynchronising on the next record magic that starts a
//! fully verified record.

mod codec;
mod format;
mod index;
mod pack;
mod store;

use std::fmt;
use std::io;
use std::path::PathBuf;

use ekacas::Digest;

pub use codec::ZSTD_LEVEL;
pub(crate) use format::EncodedRecord;
pub use format::{
    CHECK_LEN, PACK_HEADER_LEN, PACK_MAGIC, RECORD_HEADER_LEN, RECORD_MAGIC, RecordError,
};
pub use index::{IndexError, MemoryIndex, ObjectIndex};
pub use pack::{
    PACK_TARGET_SIZE, PackScan, RebuildReport, ScanIssue, list_packs, pack_file_name,
    pack_sync_note, rebuild_index, scan_pack,
};
pub use store::{CommitSet, FileReader, IngestLease, ObjectStore, StoreOptions, StoredFile};
pub(crate) use store::{Precheck, Tracking, prepare_record};

/// The kind of a stored object (the record's `kind` byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum ObjectKind {
    /// File content of at most `CHUNK_MAX` bytes.
    Chunk = 1,
    /// A `directory.v1` encoding.
    Directory = 2,
    /// A `blob.v1` chunk list, stored under the blob digest.
    BlobIndex = 3,
}

impl ObjectKind {
    /// The kind for a record byte, if known.
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Chunk),
            2 => Some(Self::Directory),
            3 => Some(Self::BlobIndex),
            _ => None,
        }
    }
}

impl fmt::Display for ObjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Chunk => "chunk",
            Self::Directory => "directory",
            Self::BlobIndex => "blob-index",
        })
    }
}

/// How a record's data is stored (the record's `codec` byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Codec {
    /// Uncompressed.
    Raw = 0,
    /// One zstd frame.
    Zstd = 1,
}

impl Codec {
    /// The codec for a record byte, if known.
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Raw),
            1 => Some(Self::Zstd),
            _ => None,
        }
    }
}

/// The key of an object in the index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectKey {
    /// Object kind.
    pub kind: ObjectKind,
    /// Object digest (for a blob index, the blob digest).
    pub digest: Digest,
}

/// Where an object's record lives, and what the index needs to read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjectLocation {
    /// Pack id.
    pub pack: u32,
    /// Byte offset of the record (its magic) in the pack.
    pub offset: u64,
    /// Codec of the stored data.
    pub codec: Codec,
    /// Decompressed length.
    pub raw_len: u32,
    /// Stored (possibly compressed) length.
    pub stored_len: u32,
}

/// One index row: an object's key and location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjectEntry {
    /// Object kind.
    pub kind: ObjectKind,
    /// Object digest.
    pub digest: Digest,
    /// Record location.
    pub location: ObjectLocation,
}

impl ObjectEntry {
    /// The entry's key.
    pub fn key(&self) -> ObjectKey {
        ObjectKey {
            kind: self.kind,
            digest: self.digest,
        }
    }

    /// Bytes the record occupies in its pack (header plus data).
    pub fn record_len(&self) -> u64 {
        format::header_len(self.kind) as u64 + u64::from(self.location.stored_len)
    }
}

/// Errors from the object layer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ObjectError {
    /// A filesystem operation failed.
    #[error("{op} {}: {source}", path.display())]
    Io {
        /// What was being done.
        op: &'static str,
        /// The file or directory.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// The object is not in the index (or pending).
    #[error("{kind} {digest} not found")]
    NotFound {
        /// Object kind.
        kind: ObjectKind,
        /// Object digest.
        digest: Digest,
    },
    /// The object is indexed but its record is missing, torn or corrupt.
    #[error("{kind} {digest} in pack {pack} at {offset} is corrupt: {reason}")]
    Corrupt {
        /// Object kind.
        kind: ObjectKind,
        /// Object digest.
        digest: Digest,
        /// Pack id.
        pack: u32,
        /// Record offset.
        offset: u64,
        /// What failed.
        reason: RecordError,
    },
    /// A stored object verified but does not decode as its kind.
    #[error("{kind} {digest} does not decode: {reason}")]
    Invalid {
        /// Object kind.
        kind: ObjectKind,
        /// Object digest.
        digest: Digest,
        /// Decoder message.
        reason: String,
    },
    /// The object is too large for its kind or for a record.
    #[error("{kind} of {len} bytes is too large")]
    TooLarge {
        /// Object kind.
        kind: ObjectKind,
        /// Its length.
        len: u64,
    },
    /// A streamed file did not have the declared size, or reading it failed.
    #[error("file input: {0}")]
    Input(String),
    /// Compressing an object failed.
    #[error("compressing: {0}")]
    Compress(#[source] io::Error),
    /// The writer failed earlier and the store must be reopened.
    #[error("the pack writer failed earlier: {0}")]
    WriterFailed(String),
    /// The object index failed.
    #[error(transparent)]
    Index(#[from] IndexError),
}
