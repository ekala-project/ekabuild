//! Pack file and pack record formats (frozen once data is stored; see the
//! [module docs](super)).

use ekacas::{BlobIndex, DIGEST_LEN, Digest};

use super::{Codec, ObjectEntry, ObjectKind, ObjectLocation};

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

/// The pack file header for pack `id`.
pub(crate) fn pack_header(id: u32) -> [u8; PACK_HEADER_LEN as usize] {
    let mut h = [0u8; PACK_HEADER_LEN as usize];
    h[..8].copy_from_slice(&PACK_MAGIC);
    h[8..12].copy_from_slice(&id.to_le_bytes());
    h
}

/// Parses a pack header, returning the pack id.
pub(crate) fn parse_pack_header(bytes: &[u8]) -> Option<u32> {
    let h = bytes.get(..PACK_HEADER_LEN as usize)?;
    if h[..8] != PACK_MAGIC || h[12..16] != [0; 4] {
        return None;
    }
    Some(u32::from_le_bytes(h[8..12].try_into().ok()?))
}

/// Total header length of a record of `kind`.
pub(crate) const fn header_len(kind: ObjectKind) -> usize {
    match kind {
        ObjectKind::BlobIndex => RECORD_HEADER_LEN + CHECK_LEN,
        ObjectKind::Chunk | ObjectKind::Directory => RECORD_HEADER_LEN,
    }
}

/// An encoded record, ready to append, plus what the index needs.
#[derive(Debug)]
pub(crate) struct EncodedRecord {
    pub(crate) codec: Codec,
    pub(crate) raw_len: u32,
    pub(crate) stored_len: u32,
    pub(crate) bytes: Vec<u8>,
}

impl EncodedRecord {
    pub(crate) fn location(&self, pack: u32, offset: u64) -> ObjectLocation {
        ObjectLocation {
            pack,
            offset,
            codec: self.codec,
            raw_len: self.raw_len,
            stored_len: self.stored_len,
        }
    }
}

/// Builds a record. `stored` is `raw` compressed with `codec`. `check` is
/// `BLAKE3(raw)`, written only for blob-index records.
pub(crate) fn encode_record(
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

/// A parsed record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordHeader {
    pub(crate) kind: ObjectKind,
    pub(crate) digest: Digest,
    pub(crate) codec: Codec,
    pub(crate) raw_len: u32,
    pub(crate) stored_len: u32,
    pub(crate) check: Option<Digest>,
}

impl RecordHeader {
    pub(crate) fn len(&self) -> usize {
        header_len(self.kind)
    }
}

/// Why a record failed to parse or verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RecordError {
    /// The record runs past the end of the pack.
    #[error("record is truncated")]
    Truncated,
    /// The pack file the index points at does not exist.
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
    /// The header does not match the index entry that pointed at it.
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
    InvalidBlobIndex(#[from] ekacas::BlobIndexError),
}

/// Parses a record header from the start of `bytes`.
pub(crate) fn parse_header(bytes: &[u8]) -> Result<RecordHeader, RecordError> {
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
    if codec == Codec::Raw && raw_len != stored_len {
        return Err(RecordError::RawLengthMismatch {
            raw: raw_len,
            stored: stored_len,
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

fn read_u32(b: &[u8]) -> Result<u32, RecordError> {
    Ok(u32::from_le_bytes(
        b.try_into().map_err(|_| RecordError::Truncated)?,
    ))
}

/// Decodes and verifies a record's payload against its header. Returns the
/// raw (decompressed) bytes.
///
/// - chunk and directory: `BLAKE3(raw) == digest`;
/// - blob index: `BLAKE3(raw) == check` and `raw` is a valid `blob.v1`
///   (the index itself is verified against the blob digest by re-hashing
///   the content when the file is read; see [`ekacas::blob`]).
pub(crate) fn decode_payload(h: &RecordHeader, stored: &[u8]) -> Result<Vec<u8>, RecordError> {
    let raw = match h.codec {
        Codec::Raw => stored.to_vec(),
        Codec::Zstd => decompress(stored, h.raw_len)?,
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

fn decompress(stored: &[u8], raw_len: u32) -> Result<Vec<u8>, RecordError> {
    // Never let a (possibly corrupt) length drive a large allocation: the
    // frame must declare exactly `raw_len` bytes of content.
    match zstd::zstd_safe::get_frame_content_size(stored) {
        Ok(Some(n)) if n == u64::from(raw_len) => {}
        _ => {
            return Err(RecordError::Decompress(
                "frame content size does not match raw_len".into(),
            ));
        }
    }
    let raw = super::codec::decompress(stored, raw_len as usize)
        .map_err(|e| RecordError::Decompress(e.to_string()))?;
    if raw.len() != raw_len as usize {
        return Err(RecordError::Decompress(format!(
            "decompressed {} bytes, expected {raw_len}",
            raw.len()
        )));
    }
    Ok(raw)
}

/// Parses and verifies the record at the start of `bytes`, returning its
/// header and total length. Used by the scanner.
pub(crate) fn parse_record(bytes: &[u8]) -> Result<(RecordHeader, usize), RecordError> {
    let h = parse_header(bytes)?;
    let start = h.len();
    let end = start
        .checked_add(h.stored_len as usize)
        .ok_or(RecordError::Truncated)?;
    let stored = bytes.get(start..end).ok_or(RecordError::Truncated)?;
    decode_payload(&h, stored)?;
    Ok((h, end))
}

/// The index entry for a record parsed at `offset` of pack `pack`.
pub(crate) fn entry_of(h: &RecordHeader, pack: u32, offset: u64) -> ObjectEntry {
    ObjectEntry {
        kind: h.kind,
        digest: h.digest,
        location: ObjectLocation {
            pack,
            offset,
            codec: h.codec,
            raw_len: h.raw_len,
            stored_len: h.stored_len,
        },
    }
}
