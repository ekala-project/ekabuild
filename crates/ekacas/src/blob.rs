//! [`BlobIndex`]: the frozen `blob.v1` chunk list of a large file, plus
//! streaming chunking ([`chunk_reader`]) and whole-blob verification
//! ([`BlobVerifier`]).
//!
//! # Identity
//!
//! A blob's digest is always `BLAKE3(whole contents)` (Decision 19), whether
//! or not it is chunked:
//!
//! - a blob of at most [`CHUNK_THRESHOLD`] bytes is stored as one chunk, so
//!   its blob digest *is* its chunk digest and it has no index;
//! - a larger blob is cut into FastCDC chunks (see [`crate::chunking`]) and
//!   described by a `blob.v1` index. Stores keep the index **under the blob
//!   digest** with the object kind `blob-index`.
//!
//! The index is therefore *not* addressed by its own hash. A reader verifies
//! it by fetching the chunks it lists (each chunk is verified against its own
//! digest), concatenating them in order and checking that
//! `BLAKE3(concatenation)` equals the blob digest the index was stored under
//! ([`BlobVerifier`]). A corrupt or substituted index is caught at the end of
//! the read at the latest: a reader that streams content must not treat it as
//! valid before [`BlobVerifier::finish`] succeeds.
//!
//! # Encoding (`blob.v1`, frozen)
//!
//! ```text
//! u64le total_size
//! u64le chunk_count
//! chunk_count times, in content order:
//!   32-byte chunk digest (BLAKE3 of the chunk bytes)
//!   u32le chunk_len
//! ```
//!
//! The encoding is `16 + 36 * chunk_count` bytes. [`BlobIndex::decode`]
//! accepts exactly the outputs of [`BlobIndex::encode`] for valid indexes:
//!
//! - the length must be exactly `16 + 36 * chunk_count`;
//! - every `chunk_len` is in `1..=CHUNK_MAX`, and every chunk but the last is
//!   at least `CHUNK_MIN` long (FastCDC never cuts shorter);
//! - the lengths sum to `total_size` without overflow;
//! - `total_size > CHUNK_THRESHOLD`: smaller blobs have no index.
//!
//! Like `directory.v1`, the encoding carries no magic or domain separation;
//! the object kind comes from context. **This format is frozen**: changing it
//! needs a `blob.v2`, not new golden values.

use std::io::{self, Read};

use crate::chunking::{CHUNK_AVG, CHUNK_MAX, CHUNK_MIN, CHUNK_THRESHOLD, is_chunked};
use crate::digest::{BlobDigest, ChunkDigest, DIGEST_LEN, Digest};

/// Bytes of the fixed `blob.v1` header (`total_size`, `chunk_count`).
pub const BLOB_INDEX_HEADER_LEN: usize = 16;
/// Bytes of one `blob.v1` chunk entry (digest, `u32le` length).
pub const BLOB_INDEX_ENTRY_LEN: usize = DIGEST_LEN + 4;

/// One entry of a [`BlobIndex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlobChunk {
    /// BLAKE3 of the chunk bytes.
    pub digest: ChunkDigest,
    /// Chunk length in bytes, `1..=CHUNK_MAX`.
    pub len: u32,
}

/// Errors from building or decoding a [`BlobIndex`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BlobIndexError {
    /// The encoding is shorter than its header.
    #[error("blob index is {0} bytes, shorter than its 16-byte header")]
    TooShort(usize),
    /// The encoding length does not match the declared chunk count.
    #[error("blob index declares {count} chunks but is {len} bytes")]
    LengthMismatch {
        /// Declared chunk count.
        count: u64,
        /// Actual encoding length.
        len: usize,
    },
    /// A chunk length is zero or above `CHUNK_MAX`.
    #[error("chunk {index} has invalid length {len}")]
    ChunkLength {
        /// Position of the chunk.
        index: usize,
        /// Its length.
        len: u32,
    },
    /// A chunk other than the last is shorter than `CHUNK_MIN`.
    #[error("non-final chunk {index} is {len} bytes, below CHUNK_MIN")]
    ShortChunk {
        /// Position of the chunk.
        index: usize,
        /// Its length.
        len: u32,
    },
    /// The chunk lengths do not sum to the declared total size.
    #[error("chunk lengths sum to {sum}, declared total size is {total}")]
    SizeMismatch {
        /// Declared total size.
        total: u64,
        /// Sum of chunk lengths (saturating).
        sum: u64,
    },
    /// The blob is small enough to be a single chunk, so it has no index.
    #[error("blob of {0} bytes is not above CHUNK_THRESHOLD and has no index")]
    NotChunked(u64),
}

/// The ordered chunk list of a blob larger than [`CHUNK_THRESHOLD`]
/// (`blob.v1`, see the [module docs](self)).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BlobIndex {
    total_size: u64,
    chunks: Vec<BlobChunk>,
}

impl BlobIndex {
    /// Builds an index from chunks in content order, validating it as
    /// [`decode`](Self::decode) would.
    pub fn new(chunks: Vec<BlobChunk>) -> Result<Self, BlobIndexError> {
        let total = chunks
            .iter()
            .try_fold(0u64, |acc, c| acc.checked_add(u64::from(c.len)))
            .ok_or(BlobIndexError::SizeMismatch {
                total: u64::MAX,
                sum: u64::MAX,
            })?;
        let index = Self {
            total_size: total,
            chunks,
        };
        index.validate()?;
        Ok(index)
    }

    /// Chunks `contents` and builds its index, returning the blob digest too.
    /// Returns `None` for contents of at most [`CHUNK_THRESHOLD`] bytes,
    /// which are a single chunk and have no index.
    pub fn from_contents(contents: &[u8]) -> Option<(BlobDigest, Self)> {
        if !is_chunked(contents.len() as u64) {
            return None;
        }
        let chunks = crate::chunking::chunk_boundaries(contents)
            .iter()
            .filter_map(|r| {
                let range = r.as_range()?;
                Some(BlobChunk {
                    digest: ChunkDigest::of(&contents[range]),
                    len: r.length,
                })
            })
            .collect();
        Some((
            BlobDigest::of(contents),
            Self {
                total_size: contents.len() as u64,
                chunks,
            },
        ))
    }

    fn validate(&self) -> Result<(), BlobIndexError> {
        if self.total_size <= CHUNK_THRESHOLD {
            return Err(BlobIndexError::NotChunked(self.total_size));
        }
        let last = self.chunks.len().saturating_sub(1);
        let mut sum = 0u64;
        for (index, c) in self.chunks.iter().enumerate() {
            if c.len == 0 || c.len > CHUNK_MAX {
                return Err(BlobIndexError::ChunkLength { index, len: c.len });
            }
            if index != last && c.len < CHUNK_MIN {
                return Err(BlobIndexError::ShortChunk { index, len: c.len });
            }
            sum = sum.saturating_add(u64::from(c.len));
        }
        if sum != self.total_size {
            return Err(BlobIndexError::SizeMismatch {
                total: self.total_size,
                sum,
            });
        }
        Ok(())
    }

    /// Total blob size in bytes.
    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    /// The chunks in content order.
    pub fn chunks(&self) -> &[BlobChunk] {
        &self.chunks
    }

    /// The canonical `blob.v1` encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(&self.total_size.to_le_bytes());
        out.extend_from_slice(&(self.chunks.len() as u64).to_le_bytes());
        for c in &self.chunks {
            out.extend_from_slice(c.digest.as_bytes());
            out.extend_from_slice(&c.len.to_le_bytes());
        }
        out
    }

    /// Exact length of [`encode`](Self::encode)'s output.
    pub fn encoded_len(&self) -> usize {
        BLOB_INDEX_HEADER_LEN + BLOB_INDEX_ENTRY_LEN * self.chunks.len()
    }

    /// Strictly decodes a `blob.v1` encoding (rules in the
    /// [module docs](self)).
    ///
    /// The declared count is checked against the input length before any
    /// allocation. Decoding does not prove the index matches a blob digest;
    /// see [`BlobVerifier`].
    pub fn decode(bytes: &[u8]) -> Result<Self, BlobIndexError> {
        let (header, body) = bytes
            .split_first_chunk::<BLOB_INDEX_HEADER_LEN>()
            .ok_or(BlobIndexError::TooShort(bytes.len()))?;
        let (total, count) = header.split_at(8);
        let total_size = u64::from_le_bytes(total.try_into().unwrap_or_default());
        let count = u64::from_le_bytes(count.try_into().unwrap_or_default());
        let expected = usize::try_from(count)
            .ok()
            .and_then(|n| n.checked_mul(BLOB_INDEX_ENTRY_LEN));
        if expected != Some(body.len()) {
            return Err(BlobIndexError::LengthMismatch {
                count,
                len: bytes.len(),
            });
        }
        let chunks = body
            .as_chunks::<BLOB_INDEX_ENTRY_LEN>()
            .0
            .iter()
            .map(|e| {
                let (d, l) = e.split_at(DIGEST_LEN);
                BlobChunk {
                    digest: ChunkDigest::from_bytes(d.try_into().unwrap_or_default()),
                    len: u32::from_le_bytes(l.try_into().unwrap_or_default()),
                }
            })
            .collect();
        let index = Self { total_size, chunks };
        index.validate()?;
        Ok(index)
    }
}

/// Errors from [`BlobVerifier::finish`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BlobVerifyError {
    /// The content length differs from the expected size.
    #[error("blob content is {actual} bytes, expected {expected}")]
    Size {
        /// Expected size.
        expected: u64,
        /// Bytes seen.
        actual: u64,
    },
    /// The content hashes to a different digest.
    #[error("blob content hashes to {actual}, expected {expected}")]
    Digest {
        /// Expected blob digest.
        expected: BlobDigest,
        /// Digest of the bytes seen.
        actual: BlobDigest,
    },
}

/// Re-hashes a blob's content as it is read back and checks it against the
/// blob digest. This is how readers verify a [`BlobIndex`].
#[derive(Debug, Clone)]
pub struct BlobVerifier {
    expected: BlobDigest,
    expected_size: Option<u64>,
    seen: u64,
    hasher: blake3::Hasher,
}

impl BlobVerifier {
    /// Verifies content against `expected`, and against `size` if given.
    pub fn new(expected: BlobDigest, size: Option<u64>) -> Self {
        Self {
            expected,
            expected_size: size,
            seen: 0,
            hasher: blake3::Hasher::new(),
        }
    }

    /// Feeds the next bytes of content.
    pub fn update(&mut self, bytes: &[u8]) {
        self.seen = self.seen.saturating_add(bytes.len() as u64);
        self.hasher.update(bytes);
    }

    /// Bytes fed so far.
    pub fn seen(&self) -> u64 {
        self.seen
    }

    /// Checks the size and digest of everything fed.
    pub fn finish(&self) -> Result<(), BlobVerifyError> {
        if let Some(expected) = self.expected_size
            && expected != self.seen
        {
            return Err(BlobVerifyError::Size {
                expected,
                actual: self.seen,
            });
        }
        let actual = BlobDigest::new(Digest::from(self.hasher.finalize()));
        if actual != self.expected {
            return Err(BlobVerifyError::Digest {
                expected: self.expected,
                actual,
            });
        }
        Ok(())
    }
}

/// Errors from [`chunk_reader`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ChunkReaderError<E> {
    /// Reading the input failed.
    #[error("reading blob content: {0}")]
    Io(#[from] io::Error),
    /// The input ended before the declared size.
    #[error("blob content ended after {actual} bytes, expected {expected}")]
    TooShort {
        /// Declared size.
        expected: u64,
        /// Bytes read.
        actual: u64,
    },
    /// The input had more bytes than the declared size.
    #[error("blob content is longer than the declared {expected} bytes")]
    TooLong {
        /// Declared size.
        expected: u64,
    },
    /// The chunk callback failed.
    #[error("chunk sink: {0}")]
    Sink(#[source] E),
}

/// The result of [`chunk_reader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkedBlob {
    /// BLAKE3 of the whole content.
    pub digest: BlobDigest,
    /// Content size in bytes.
    pub size: u64,
    /// The chunk list, for blobs above [`CHUNK_THRESHOLD`]; `None` for a
    /// single-chunk blob, whose only chunk digest is the blob digest.
    pub index: Option<BlobIndex>,
}

/// Size of [`chunk_reader`]'s window. Must be well above `CHUNK_MAX`.
const WINDOW: usize = 1 << 20;

/// Streams exactly `size` bytes from `reader`, cutting them into chunks with
/// the frozen parameters, and calls `sink(digest, bytes)` for each chunk in
/// order. The whole-blob digest is computed in the same pass.
///
/// - The cut points are identical to [`chunk_boundaries`] over the whole
///   content: a FastCDC cut depends only on the next `CHUNK_MAX` bytes after
///   the chunk start (or on the end of input), and a cut is only taken once
///   that much is buffered or the input has ended.
/// - A blob of at most [`CHUNK_THRESHOLD`] bytes yields exactly one chunk,
///   the empty blob included (zero bytes, digest `BLAKE3("")`).
/// - Fails if `reader` yields fewer or more than `size` bytes. Memory use is
///   bounded by a 1 MiB window.
///
/// [`chunk_boundaries`]: crate::chunking::chunk_boundaries
pub fn chunk_reader<R, F, E>(
    mut reader: R,
    size: u64,
    mut sink: F,
) -> Result<ChunkedBlob, ChunkReaderError<E>>
where
    R: Read,
    F: FnMut(ChunkDigest, &[u8]) -> Result<(), E>,
{
    if !is_chunked(size) {
        // size <= CHUNK_THRESHOLD = 64 KiB fits in usize.
        let mut buf = vec![0u8; size as usize];
        let got = read_full(&mut reader, &mut buf)?;
        if got < buf.len() {
            return Err(ChunkReaderError::TooShort {
                expected: size,
                actual: got as u64,
            });
        }
        ensure_eof(&mut reader, size)?;
        let digest = ChunkDigest::of(&buf);
        sink(digest, &buf).map_err(ChunkReaderError::Sink)?;
        return Ok(ChunkedBlob {
            digest: BlobDigest::new(digest.digest()),
            size,
            index: None,
        });
    }

    let mut hasher = blake3::Hasher::new();
    let mut chunks = Vec::with_capacity(usize::try_from(size / u64::from(CHUNK_AVG)).unwrap_or(0));
    let mut buf = vec![0u8; WINDOW];
    let mut filled = 0usize;
    let mut total = 0u64;
    loop {
        // Fill the window, up to `size` bytes in total.
        let want = usize::try_from(size - total)
            .unwrap_or(usize::MAX)
            .min(WINDOW - filled);
        let got = read_full(&mut reader, &mut buf[filled..filled + want])?;
        filled += got;
        total += got as u64;
        if got < want {
            return Err(ChunkReaderError::TooShort {
                expected: size,
                actual: total,
            });
        }
        let eof = total == size;
        let window = &buf[..filled];
        let cdc = fastcdc::v2020::FastCDC::new(window, CHUNK_MIN, CHUNK_AVG, CHUNK_MAX);
        let mut start = 0usize;
        while start < filled && (eof || filled - start >= CHUNK_MAX as usize) {
            let (_, end) = cdc.cut(start, filled - start);
            let bytes = &window[start..end];
            hasher.update(bytes);
            let digest = ChunkDigest::of(bytes);
            sink(digest, bytes).map_err(ChunkReaderError::Sink)?;
            chunks.push(BlobChunk {
                digest,
                // FastCDC never yields a chunk longer than CHUNK_MAX.
                len: (end - start) as u32,
            });
            start = end;
        }
        buf.copy_within(start..filled, 0);
        filled -= start;
        if eof {
            break;
        }
    }
    ensure_eof(&mut reader, size)?;
    Ok(ChunkedBlob {
        digest: BlobDigest::new(Digest::from(hasher.finalize())),
        size,
        index: Some(BlobIndex {
            total_size: size,
            chunks,
        }),
    })
}

/// Reads until `buf` is full or EOF; returns the bytes read.
fn read_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match reader.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

fn ensure_eof<R: Read, E>(reader: &mut R, size: u64) -> Result<(), ChunkReaderError<E>> {
    let mut probe = [0u8; 1];
    if read_full(reader, &mut probe)? != 0 {
        return Err(ChunkReaderError::TooLong { expected: size });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunking::chunk_boundaries;

    fn data(len: usize, seed: u8) -> Vec<u8> {
        let mut h = blake3::Hasher::new_keyed(&[seed; 32]);
        h.update(b"ekacas blob test");
        let mut out = vec![0u8; len];
        h.finalize_xof().fill(&mut out);
        out
    }

    fn stream(d: &[u8]) -> ChunkedBlob {
        let mut seen = Vec::new();
        let out = chunk_reader(d, d.len() as u64, |digest, bytes: &[u8]| {
            assert_eq!(digest, ChunkDigest::of(bytes));
            seen.extend_from_slice(bytes);
            Ok::<(), ()>(())
        })
        .unwrap();
        assert_eq!(seen, d);
        out
    }

    #[test]
    fn stream_matches_in_memory_chunking() {
        for len in [
            0usize,
            1,
            65535,
            65536,
            65537,
            200_000,
            WINDOW - 1,
            WINDOW,
            WINDOW + 1,
            3 * WINDOW + 12345,
        ] {
            let d = data(len, 1);
            let out = stream(&d);
            assert_eq!(out.digest, BlobDigest::of(&d), "len {len}");
            assert_eq!(out.size, len as u64);
            match BlobIndex::from_contents(&d) {
                None => assert!(out.index.is_none()),
                Some((digest, index)) => {
                    assert_eq!(digest, out.digest);
                    assert_eq!(out.index.as_ref(), Some(&index));
                    let lens: Vec<u32> = chunk_boundaries(&d).iter().map(|c| c.length).collect();
                    let got: Vec<u32> = index.chunks().iter().map(|c| c.len).collect();
                    assert_eq!(got, lens);
                    assert_eq!(BlobIndex::decode(&index.encode()).unwrap(), index);
                }
            }
        }
    }

    #[test]
    fn stream_size_mismatch() {
        let d = data(100_000, 2);
        let r = chunk_reader(&d[..], 100_001, |_, _| Ok::<(), ()>(()));
        assert!(matches!(r, Err(ChunkReaderError::TooShort { .. })));
        let r = chunk_reader(&d[..], 99_999, |_, _| Ok::<(), ()>(()));
        assert!(matches!(r, Err(ChunkReaderError::TooLong { .. })));
        let r = chunk_reader(&d[..10], 9, |_, _| Ok::<(), ()>(()));
        assert!(matches!(r, Err(ChunkReaderError::TooLong { .. })));
        let r = chunk_reader(&d[..10], 11, |_, _| Ok::<(), ()>(()));
        assert!(matches!(r, Err(ChunkReaderError::TooShort { .. })));
    }

    #[test]
    fn verifier() {
        let d = data(300_000, 3);
        let (digest, index) = BlobIndex::from_contents(&d).unwrap();
        let mut v = BlobVerifier::new(digest, Some(index.total_size()));
        let mut pos = 0usize;
        for c in index.chunks() {
            v.update(&d[pos..pos + c.len as usize]);
            pos += c.len as usize;
        }
        v.finish().unwrap();
        let mut bad = BlobVerifier::new(digest, Some(index.total_size()));
        bad.update(&d[..d.len() - 1]);
        bad.update(b"x");
        assert!(matches!(bad.finish(), Err(BlobVerifyError::Digest { .. })));
        let mut short = BlobVerifier::new(digest, Some(index.total_size()));
        short.update(&d[1..]);
        assert!(matches!(short.finish(), Err(BlobVerifyError::Size { .. })));
    }

    #[test]
    fn new_validates() {
        let c = |len| BlobChunk {
            digest: ChunkDigest::from_bytes([1; 32]),
            len,
        };
        assert!(BlobIndex::new(vec![c(CHUNK_MAX), c(1)]).is_ok());
        assert_eq!(
            BlobIndex::new(vec![c(CHUNK_MAX)]),
            Err(BlobIndexError::NotChunked(u64::from(CHUNK_MAX)))
        );
        assert!(matches!(
            BlobIndex::new(vec![c(CHUNK_MAX), c(0), c(5)]),
            Err(BlobIndexError::ChunkLength { index: 1, len: 0 })
        ));
        assert!(matches!(
            BlobIndex::new(vec![c(CHUNK_MAX + 1), c(5)]),
            Err(BlobIndexError::ChunkLength { index: 0, .. })
        ));
        assert!(matches!(
            BlobIndex::new(vec![c(CHUNK_MIN - 1), c(CHUNK_MAX), c(5)]),
            Err(BlobIndexError::ShortChunk { index: 0, .. })
        ));
        assert_eq!(BlobIndex::decode(&[]), Err(BlobIndexError::TooShort(0)));
    }
}
