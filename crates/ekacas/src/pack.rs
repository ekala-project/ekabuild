//! Pack files (`EKBPACK1`) and pack records (`EKOB`): the format shared by
//! the local object store and the wire (published packs, Decision 30 D2).
//!
//! This module is the format only: encoding, parsing and verification of
//! in-memory bytes. File handling, indexing and IO policy live with the
//! user (`ekabuild-store`'s `objects` module for the local store). The
//! byte-level definition is in `FORMATS.md` (§ Packs).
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
//! Every record is self-verifying: [`decode_payload`] decompresses with a cap
//! of `raw_len` and checks BLAKE3 against the digest (or `check`).
//! [`parse_header`] bounds `raw_len` before anything is allocated or
//! decompressed, so a small record cannot make a reader inflate gigabytes
//! before the hash check fails (concern 281): a cap per kind
//! ([`max_raw_len`]) and, for a zstd blob index, a ratio
//! ([`zstd_ratio_ok`]). Encoders store a record raw unless zstd makes it
//! strictly smaller (and, for a blob index, stays within the ratio), so
//! decoders reject a zstd record that is not smaller
//! ([`RecordError::NonCanonical`]).

use std::fmt;
use std::io;

use crate::blob::{BlobIndex, BlobIndexError};
use crate::chunking::CHUNK_MAX;
use crate::digest::{DIGEST_LEN, Digest};
use crate::directory::MAX_DIRECTORY_LEN;
use crate::frame;

pub use crate::frame::ZSTD_LEVEL;

/// Magic at the start of every pack file.
pub const PACK_MAGIC: [u8; 8] = *b"EKBPACK1";
/// Length of the pack file header: magic, `u32le` pack id, 4 zero bytes.
pub const PACK_HEADER_LEN: u64 = 16;
/// Magic at the start of every record.
pub const RECORD_MAGIC: [u8; 4] = *b"EKOB";
/// Length of the fixed record header (without the blob-index check field).
pub const RECORD_HEADER_LEN: usize = 4 + 1 + DIGEST_LEN + 1 + 4 + 4;
/// Length of the extra check field that follows the header of
/// [`ObjectKind::BlobIndex`] records.
pub const CHECK_LEN: usize = DIGEST_LEN;
/// The pack id of every published (wire) pack.
pub const PUBLISHED_PACK_ID: u32 = 0;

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

    /// Total header length of a record of this kind.
    pub const fn record_header_len(self) -> usize {
        header_len(self)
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

/// The pack file header for pack `id`.
pub fn pack_header(id: u32) -> [u8; PACK_HEADER_LEN as usize] {
    let mut h = [0u8; PACK_HEADER_LEN as usize];
    h[..8].copy_from_slice(&PACK_MAGIC);
    h[8..12].copy_from_slice(&id.to_le_bytes());
    h
}

/// Parses a pack header, returning the pack id.
pub fn parse_pack_header(bytes: &[u8]) -> Option<u32> {
    let h = bytes.get(..PACK_HEADER_LEN as usize)?;
    if h[..8] != PACK_MAGIC || h[12..16] != [0; 4] {
        return None;
    }
    Some(u32::from_le_bytes(h[8..12].try_into().ok()?))
}

/// Total header length of a record of `kind`.
pub const fn header_len(kind: ObjectKind) -> usize {
    match kind {
        ObjectKind::BlobIndex => RECORD_HEADER_LEN + CHECK_LEN,
        ObjectKind::Chunk | ObjectKind::Directory => RECORD_HEADER_LEN,
    }
}

/// The largest `raw_len` a record of `kind` may declare (`FORMATS.md`
/// §2.2): `CHUNK_MAX` (64 KiB) for a chunk,
/// [`MAX_DIRECTORY_LEN`](crate::directory::MAX_DIRECTORY_LEN) (64 MiB) for
/// a directory; a blob index has no cap below `u32::MAX` (a file's size is
/// not bounded), its zstd records are bounded by [`zstd_ratio_ok`] instead.
/// Readers reject a larger declaration before allocating; writers refuse
/// to produce one.
pub const fn max_raw_len(kind: ObjectKind) -> u32 {
    match kind {
        ObjectKind::Chunk => CHUNK_MAX,
        ObjectKind::Directory => MAX_DIRECTORY_LEN as u32,
        ObjectKind::BlobIndex => u32::MAX,
    }
}

/// Largest ratio `raw_len / stored_len` of a zstd blob-index record, plus
/// [`BLOB_INDEX_ZSTD_SLACK`]: `raw_len ≤ 2 × stored_len + 4096`.
pub const BLOB_INDEX_ZSTD_RATIO: u64 = 2;
/// Bytes a zstd blob-index record may decompress to beyond
/// [`BLOB_INDEX_ZSTD_RATIO`] times its stored length.
pub const BLOB_INDEX_ZSTD_SLACK: u64 = 4096;

/// Whether a record of `kind` stored as zstd in `stored_len` bytes may
/// declare `raw_len` (`FORMATS.md` §2.2, concern 281). Always true but for
/// blob indexes, which must satisfy `raw_len ≤ 2 × stored_len + 4096`. A
/// `blob.v1` is 36-byte entries of a 32-byte BLAKE3 digest (incompressible)
/// and a length, so a real one compresses by under 2 % (measured ratios
/// 1.006 to 1.016 at level 3, up to 1.025 at level 19, on libLLVM,
/// firmware and 213 to 567 MB tarballs) and a file half random, half zeros
/// gives 1.31; only
/// repeated chunks (long runs of one byte) compress further. Such an index
/// is stored raw by the writers, so the rule refuses no object, while a
/// bomb's amplification is bounded by 2× plus 4 KiB.
pub const fn zstd_ratio_ok(kind: ObjectKind, raw_len: u32, stored_len: u32) -> bool {
    match kind {
        ObjectKind::BlobIndex => {
            (raw_len as u64) <= BLOB_INDEX_ZSTD_RATIO * stored_len as u64 + BLOB_INDEX_ZSTD_SLACK
        }
        ObjectKind::Chunk | ObjectKind::Directory => true,
    }
}

/// Compresses an object's raw bytes for a record: `(Codec::Zstd, Some(frame))`
/// when one zstd frame at [`ZSTD_LEVEL`] is strictly smaller, otherwise
/// `(Codec::Raw, None)` and the caller stores `raw` (always for empty input).
pub fn compress_object(raw: &[u8]) -> io::Result<(Codec, Option<Vec<u8>>)> {
    compress_object_level(raw, ZSTD_LEVEL)
}

/// As [`compress_object`] at zstd `level`.
pub fn compress_object_level(raw: &[u8], level: i32) -> io::Result<(Codec, Option<Vec<u8>>)> {
    if raw.is_empty() {
        return Ok((Codec::Raw, None));
    }
    let out = frame::compress_level(raw, level)?;
    if out.len() < raw.len() {
        Ok((Codec::Zstd, Some(out)))
    } else {
        Ok((Codec::Raw, None))
    }
}

/// An encoded record, ready to append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedRecord {
    /// Codec of the stored data.
    pub codec: Codec,
    /// Decompressed length.
    pub raw_len: u32,
    /// Stored length.
    pub stored_len: u32,
    /// The whole record (header and data).
    pub bytes: Vec<u8>,
}

/// Builds a record. `stored` is the raw data compressed with `codec`.
/// `check` is `BLAKE3(raw)`, required for (and only written for)
/// blob-index records. Returns `None` when `stored` does not fit a `u32` or
/// a blob-index record has no `check`.
///
/// This does not validate its inputs; [`prepare_record`] builds a valid
/// record from raw bytes.
pub fn encode_record(
    kind: ObjectKind,
    digest: Digest,
    codec: Codec,
    raw_len: u32,
    stored: &[u8],
    check: Option<Digest>,
) -> Option<EncodedRecord> {
    let stored_len = u32::try_from(stored.len()).ok()?;
    let mut bytes = Vec::with_capacity(header_len(kind) + stored.len());
    bytes.extend_from_slice(&RECORD_MAGIC);
    bytes.push(kind as u8);
    bytes.extend_from_slice(digest.as_bytes());
    bytes.push(codec as u8);
    bytes.extend_from_slice(&raw_len.to_le_bytes());
    bytes.extend_from_slice(&stored_len.to_le_bytes());
    if kind == ObjectKind::BlobIndex {
        bytes.extend_from_slice(check?.as_bytes());
    }
    bytes.extend_from_slice(stored);
    Some(EncodedRecord {
        codec,
        raw_len,
        stored_len,
        bytes,
    })
}

/// Why [`prepare_record`] failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PrepareError {
    /// The object is too large for its kind or for a record.
    #[error("{kind} of {len} bytes is too large")]
    TooLarge {
        /// Object kind.
        kind: ObjectKind,
        /// Its length.
        len: u64,
    },
    /// Compression failed.
    #[error("compressing: {0}")]
    Compress(#[source] io::Error),
}

/// Compresses `raw` and encodes its record under `digest`. Pure: the same
/// inputs always give the same bytes. The caller vouches that `digest` is
/// the object's key (BLAKE3 of `raw`, or the blob digest for a blob index).
pub fn prepare_record(
    kind: ObjectKind,
    digest: Digest,
    raw: &[u8],
) -> Result<EncodedRecord, PrepareError> {
    prepare_record_level(kind, digest, raw, ZSTD_LEVEL)
}

/// As [`prepare_record`] at zstd `level`. Any level gives a valid record
/// of the same object; `ekabuild push` publishes at a higher level than
/// the local store writes.
pub fn prepare_record_level(
    kind: ObjectKind,
    digest: Digest,
    raw: &[u8],
    level: i32,
) -> Result<EncodedRecord, PrepareError> {
    let too_large = || PrepareError::TooLarge {
        kind,
        len: raw.len() as u64,
    };
    let raw_len = u32::try_from(raw.len()).map_err(|_| too_large())?;
    if raw_len > max_raw_len(kind) {
        return Err(too_large());
    }
    let (codec, compressed) = match compress_object_level(raw, level) {
        Ok((Codec::Zstd, Some(z)))
            if !zstd_ratio_ok(kind, raw_len, u32::try_from(z.len()).unwrap_or(u32::MAX)) =>
        {
            // A blob index of repeated chunks: stored raw (concern 281).
            (Codec::Raw, None)
        }
        r => r.map_err(PrepareError::Compress)?,
    };
    let stored = compressed.as_deref().unwrap_or(raw);
    let check = (kind == ObjectKind::BlobIndex).then(|| Digest::of(raw));
    encode_record(kind, digest, codec, raw_len, stored, check).ok_or_else(too_large)
}

/// A parsed record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordHeader {
    /// Object kind.
    pub kind: ObjectKind,
    /// Object key.
    pub digest: Digest,
    /// Codec of the data.
    pub codec: Codec,
    /// Decompressed length.
    pub raw_len: u32,
    /// Stored length.
    pub stored_len: u32,
    /// `BLAKE3(raw)`, blob-index records only.
    pub check: Option<Digest>,
}

impl RecordHeader {
    /// Header length (with the check field when present).
    pub fn len(&self) -> usize {
        header_len(self.kind)
    }

    /// Always false: a header is never empty. Present for the `len` lint.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Total record length: header plus stored data.
    pub fn record_len(&self) -> u64 {
        self.len() as u64 + u64::from(self.stored_len)
    }
}

/// Why a record failed to parse or verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RecordError {
    /// The record runs past the end of the pack.
    #[error("record is truncated")]
    Truncated,
    /// The pack file the index points at does not exist (reported by
    /// store readers, never by the parsers here).
    #[error("pack file is missing")]
    PackMissing,
    /// The record magic is wrong.
    #[error("bad record magic")]
    BadMagic,
    /// Unknown object kind byte.
    #[error("unknown object kind {0}")]
    UnknownKind(u8),
    /// Unknown codec byte.
    #[error("unknown codec {0}")]
    UnknownCodec(u8),
    /// A raw record whose stored and raw lengths differ.
    #[error("raw record with stored_len {stored} != raw_len {raw}")]
    RawLengthMismatch {
        /// Declared raw length.
        raw: u32,
        /// Declared stored length.
        stored: u32,
    },
    /// The header does not match its index entry (or the expected key).
    #[error("record header does not match its index entry")]
    HeaderMismatch,
    /// Decompression failed or produced the wrong length.
    #[error("decompression failed: {0}")]
    Decompress(String),
    /// The decompressed bytes do not hash to the digest (or check field).
    #[error("content hash mismatch")]
    HashMismatch,
    /// A blob-index record whose content is not a valid `blob.v1`.
    #[error("invalid blob index: {0}")]
    InvalidBlobIndex(#[from] BlobIndexError),
    /// A record no ekacas encoder produces: a zstd record that is not
    /// strictly smaller than its raw data, or a chunk above `CHUNK_MAX`.
    #[error("non-canonical record: {0}")]
    NonCanonical(&'static str),
    /// A directory record declaring more than [`max_raw_len`] bytes, or a
    /// zstd blob-index record over [`zstd_ratio_ok`]'s bound (rejected
    /// before decompressing).
    #[error("{kind} record declares {raw_len} bytes, more than the {max} allowed")]
    TooLarge {
        /// Object kind.
        kind: ObjectKind,
        /// Declared `raw_len`.
        raw_len: u32,
        /// [`max_raw_len`] of the kind, or the ratio bound.
        max: u32,
    },
}

fn read_u32(b: &[u8]) -> Result<u32, RecordError> {
    Ok(u32::from_le_bytes(
        b.try_into().map_err(|_| RecordError::Truncated)?,
    ))
}

/// Parses a record header from the start of `bytes`. Checks the magic, the
/// kind and codec bytes and the length rules; the data is not looked at.
pub fn parse_header(bytes: &[u8]) -> Result<RecordHeader, RecordError> {
    parse_header_inner(bytes, true)
}

/// As [`parse_header`] without the blob-index ratio rule
/// ([`zstd_ratio_ok`]), for a store reading the packs **it wrote itself**:
/// a zstd blob index of repeated chunks written before the rule
/// (2026-12-31) stays readable. Never for bytes from elsewhere.
pub fn parse_header_own(bytes: &[u8]) -> Result<RecordHeader, RecordError> {
    parse_header_inner(bytes, false)
}

/// As [`parse_record`] with [`parse_header_own`].
pub fn parse_record_own(bytes: &[u8]) -> Result<(RecordHeader, usize), RecordError> {
    decode_record(bytes, parse_header_own(bytes)?).map(|(h, n, _)| (h, n))
}

fn parse_header_inner(bytes: &[u8], ratio: bool) -> Result<RecordHeader, RecordError> {
    let h = bytes
        .get(..RECORD_HEADER_LEN)
        .ok_or(RecordError::Truncated)?;
    if h[..4] != RECORD_MAGIC {
        return Err(RecordError::BadMagic);
    }
    let kind = ObjectKind::from_u8(h[4]).ok_or(RecordError::UnknownKind(h[4]))?;
    let digest = Digest::try_from(&h[5..37]).map_err(|_| RecordError::Truncated)?;
    let codec = Codec::from_u8(h[37]).ok_or(RecordError::UnknownCodec(h[37]))?;
    let raw_len = read_u32(&h[38..42])?;
    let stored_len = read_u32(&h[42..46])?;
    match codec {
        Codec::Raw if raw_len != stored_len => {
            return Err(RecordError::RawLengthMismatch {
                raw: raw_len,
                stored: stored_len,
            });
        }
        Codec::Zstd if stored_len >= raw_len => {
            return Err(RecordError::NonCanonical(
                "zstd record not smaller than its raw data",
            ));
        }
        _ => {}
    }
    let max = max_raw_len(kind);
    if raw_len > max {
        return Err(match kind {
            ObjectKind::Chunk => RecordError::NonCanonical("chunk larger than CHUNK_MAX"),
            _ => RecordError::TooLarge { kind, raw_len, max },
        });
    }
    if ratio && codec == Codec::Zstd && !zstd_ratio_ok(kind, raw_len, stored_len) {
        let bound = BLOB_INDEX_ZSTD_RATIO * u64::from(stored_len) + BLOB_INDEX_ZSTD_SLACK;
        return Err(RecordError::TooLarge {
            kind,
            raw_len,
            max: u32::try_from(bound).unwrap_or(u32::MAX),
        });
    }
    let check = if kind == ObjectKind::BlobIndex {
        let c = bytes
            .get(RECORD_HEADER_LEN..RECORD_HEADER_LEN + CHECK_LEN)
            .ok_or(RecordError::Truncated)?;
        Some(Digest::try_from(c).map_err(|_| RecordError::Truncated)?)
    } else {
        None
    };
    Ok(RecordHeader {
        kind,
        digest,
        codec,
        raw_len,
        stored_len,
        check,
    })
}

/// Decodes and verifies a record's data against its header, returning the
/// raw (decompressed) bytes.
///
/// - zstd data must be exactly one frame declaring `raw_len` bytes;
/// - chunk and directory: `BLAKE3(raw) == digest`;
/// - blob index: `BLAKE3(raw) == check` and `raw` is a valid `blob.v1`.
///   That the index really describes the blob is only proven when the blob
///   is read back and re-hashed ([`crate::BlobVerifier`]).
pub fn decode_payload(h: &RecordHeader, stored: &[u8]) -> Result<Vec<u8>, RecordError> {
    if stored.len() != h.stored_len as usize {
        return Err(RecordError::Truncated);
    }
    let raw = match h.codec {
        Codec::Raw => stored.to_vec(),
        Codec::Zstd => frame::decompress_exact(stored, h.raw_len)
            .map_err(|e| RecordError::Decompress(e.to_string()))?,
    };
    let actual = Digest::of(&raw);
    let expected = h.check.unwrap_or(h.digest);
    if actual != expected {
        return Err(RecordError::HashMismatch);
    }
    if h.kind == ObjectKind::BlobIndex {
        BlobIndex::decode(&raw)?;
    }
    Ok(raw)
}

/// As [`parse_record_raw`] for a reader that asked for one object: the
/// header's kind and digest must be `(kind, digest)`
/// ([`RecordError::HeaderMismatch`] otherwise), checked before the payload
/// is decompressed or hashed.
pub fn parse_record_for(
    bytes: &[u8],
    kind: ObjectKind,
    digest: Digest,
) -> Result<(RecordHeader, usize, Vec<u8>), RecordError> {
    let h = parse_header(bytes)?;
    if h.kind != kind || h.digest != digest {
        return Err(RecordError::HeaderMismatch);
    }
    decode_record(bytes, h)
}

/// Parses and verifies the record at the start of `bytes`, returning its
/// header and total length.
pub fn parse_record(bytes: &[u8]) -> Result<(RecordHeader, usize), RecordError> {
    parse_record_raw(bytes).map(|(h, n, _)| (h, n))
}

/// As [`parse_record`], also returning the raw (decompressed) data.
pub fn parse_record_raw(bytes: &[u8]) -> Result<(RecordHeader, usize, Vec<u8>), RecordError> {
    decode_record(bytes, parse_header(bytes)?)
}

fn decode_record(
    bytes: &[u8],
    h: RecordHeader,
) -> Result<(RecordHeader, usize, Vec<u8>), RecordError> {
    let start = h.len();
    let end = start
        .checked_add(h.stored_len as usize)
        .ok_or(RecordError::Truncated)?;
    let stored = bytes.get(start..end).ok_or(RecordError::Truncated)?;
    let raw = decode_payload(&h, stored)?;
    Ok((h, end, raw))
}

/// One verified record of a pack, from [`PackRecords`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record<'a> {
    /// Offset of the record (its magic) in the pack.
    pub offset: u64,
    /// The parsed header.
    pub header: RecordHeader,
    /// The record's bytes, verbatim (header and stored data), ready to be
    /// appended to another pack.
    pub bytes: &'a [u8],
    /// The verified raw (decompressed) data.
    pub raw: Vec<u8>,
}

/// Why a pack was rejected by [`PackRecords`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PackError {
    /// The pack header is missing or malformed.
    #[error("bad pack header")]
    BadHeader,
    /// A published pack whose id is not [`PUBLISHED_PACK_ID`].
    #[error("published pack has id {0}, expected 0")]
    NotPublished(u32),
    /// A record failed to parse or verify.
    #[error("record at offset {offset}: {reason}")]
    Record {
        /// Offset of the record.
        offset: u64,
        /// What failed.
        reason: RecordError,
    },
}

/// Strict sequential reader of a whole in-memory pack: every byte after
/// the header must belong to a verified record, with no torn tail and no
/// resynchronisation (unlike the local store's recovery scanner). Use it
/// for published packs and push uploads.
#[derive(Debug, Clone)]
pub struct PackRecords<'a> {
    bytes: &'a [u8],
    pos: usize,
    failed: bool,
}

impl<'a> PackRecords<'a> {
    /// Checks the header of a pack with any id and returns the reader and
    /// the pack id.
    pub fn new(bytes: &'a [u8]) -> Result<(Self, u32), PackError> {
        let id = parse_pack_header(bytes).ok_or(PackError::BadHeader)?;
        Ok((
            Self {
                bytes,
                pos: PACK_HEADER_LEN as usize,
                failed: false,
            },
            id,
        ))
    }

    /// Checks the header of a published pack (id [`PUBLISHED_PACK_ID`]).
    pub fn published(bytes: &'a [u8]) -> Result<Self, PackError> {
        match Self::new(bytes)? {
            (r, PUBLISHED_PACK_ID) => Ok(r),
            (_, id) => Err(PackError::NotPublished(id)),
        }
    }
}

impl<'a> Iterator for PackRecords<'a> {
    type Item = Result<Record<'a>, PackError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.pos >= self.bytes.len() {
            return None;
        }
        let offset = self.pos as u64;
        let rest = &self.bytes[self.pos..];
        match parse_record_raw(rest) {
            Ok((header, n, raw)) => {
                self.pos += n;
                Some(Ok(Record {
                    offset,
                    header,
                    bytes: &rest[..n],
                    raw,
                }))
            }
            Err(reason) => {
                self.failed = true;
                Some(Err(PackError::Record { offset, reason }))
            }
        }
    }
}

/// Builds an in-memory pack: the header, then records in the order added.
#[derive(Debug, Clone)]
pub struct PackBuilder {
    bytes: Vec<u8>,
}

impl PackBuilder {
    /// A pack with id `id` (use [`PackBuilder::published`] for wire packs).
    pub fn new(id: u32) -> Self {
        Self {
            bytes: pack_header(id).to_vec(),
        }
    }

    /// A published pack (id [`PUBLISHED_PACK_ID`]).
    pub fn published() -> Self {
        Self::new(PUBLISHED_PACK_ID)
    }

    /// Appends an encoded record and returns its offset.
    pub fn push(&mut self, rec: &EncodedRecord) -> u64 {
        self.push_bytes(&rec.bytes)
    }

    /// Appends a verified record's bytes verbatim (from [`PackRecords`] or
    /// a store read) and returns its offset. The caller vouches that the
    /// bytes are one whole verified record.
    pub fn push_bytes(&mut self, record: &[u8]) -> u64 {
        let off = self.bytes.len() as u64;
        self.bytes.extend_from_slice(record);
        off
    }

    /// Current length in bytes.
    pub fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// Whether no record has been added.
    pub fn is_empty(&self) -> bool {
        self.bytes.len() == PACK_HEADER_LEN as usize
    }

    /// The finished pack.
    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_and_parse() {
        for raw in [&b""[..], b"x", &[7u8; 5000]] {
            for kind in [ObjectKind::Chunk, ObjectKind::Directory] {
                let d = Digest::of(raw);
                let rec = prepare_record(kind, d, raw).unwrap();
                let (h, n, got) = parse_record_raw(&rec.bytes).unwrap();
                assert_eq!(n, rec.bytes.len());
                assert_eq!(got, raw);
                assert_eq!((h.kind, h.digest, h.codec), (kind, d, rec.codec));
                assert_eq!(h.record_len(), rec.bytes.len() as u64);
            }
        }
        assert_eq!(
            prepare_record(ObjectKind::Chunk, Digest::of(b""), &[0; 65537])
                .err()
                .map(|e| e.to_string()),
            Some("chunk of 65537 bytes is too large".into())
        );
    }

    #[test]
    fn non_canonical_zstd_rejected() {
        let raw = b"abc";
        let z = frame::compress(raw).unwrap();
        assert!(z.len() >= raw.len());
        let rec =
            encode_record(ObjectKind::Chunk, Digest::of(raw), Codec::Zstd, 3, &z, None).unwrap();
        assert!(matches!(
            parse_record(&rec.bytes),
            Err(RecordError::NonCanonical(_))
        ));
    }

    #[test]
    fn pack_reader() {
        let mut b = PackBuilder::published();
        assert!(b.is_empty());
        let r1 = prepare_record(ObjectKind::Chunk, Digest::of(b"a"), b"a").unwrap();
        let o1 = b.push(&r1);
        let o2 = b.push(&r1);
        assert_eq!((o1, o2), (16, 16 + r1.bytes.len() as u64));
        let pack = b.finish();
        let recs: Vec<_> = PackRecords::published(&pack)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[1].bytes, &r1.bytes[..]);
        // A torn tail is an error, not ignored.
        let torn = &pack[..pack.len() - 1];
        let res: Result<Vec<_>, _> = PackRecords::published(torn).unwrap().collect();
        assert_eq!(
            res.err(),
            Some(PackError::Record {
                offset: o2,
                reason: RecordError::Truncated
            })
        );
        let mut local = pack.clone();
        local[8] = 5;
        assert_eq!(
            PackRecords::published(&local).err(),
            Some(PackError::NotPublished(5))
        );
        assert_eq!(
            PackRecords::new(&pack[..15]).err(),
            Some(PackError::BadHeader)
        );
    }
}
