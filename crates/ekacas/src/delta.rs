//! Byte-level delta objects (`delta.v1`, object kind 4; M4b,
//! `docs/m4-design.md` §7, Decision 30). The byte-level definition is in
//! `FORMATS.md` (§ Delta objects).
//!
//! A delta turns one blob (the **base**, which a client already holds) into
//! another (the **target**): a zstd frame compressed with the whole base as
//! a raw-content prefix, exactly what `zstd --patch-from=<base>` writes and
//! `zstd -d --patch-from=<base>` reads.
//!
//! ```text
//! delta.v1:
//!   [32]   base blob digest     BLAKE3 of the whole base file
//!   [32]   target blob digest   BLAKE3 of the whole target file
//!   u64le  base_size            1..=MAX_DELTA_BLOB
//!   u64le  target_size          1..=MAX_DELTA_BLOB
//!   zstd frame                  one frame declaring target_size bytes, no
//!                               dictionary id, window <= 2^MAX_WINDOW_LOG
//!
//! record (in a delta pack):
//!   "EKOB" | u8 4 | [32] BLAKE3(delta.v1) | u8 0 (raw) | u32le len | u32le len | delta.v1
//! ```
//!
//! Decoding is bounded: the frame header is checked (declared size, window,
//! no dictionary id, one frame spanning the rest) before anything is
//! allocated, and [`Delta::apply`] decompresses in one shot into a buffer of
//! exactly `target_size` bytes, with the base borrowed, so applying a delta
//! needs `base_size + target_size` bytes plus the delta itself. The output
//! is only returned after its BLAKE3 equals the target digest: a delta is
//! never trusted, it is a cheaper way to get content the client verifies.
//!
//! Delta records are **not** objects of the local store: they are never
//! ingested, [`crate::pack::parse_header`] keeps rejecting kind 4, and they
//! are read with [`parse_record`] only.

use std::fmt;

use zstd::zstd_safe::{self, CParameter, DParameter, FrameHeaderStatus, FrameType};

use crate::digest::{BlobDigest, DIGEST_LEN, Digest};
use crate::pack::{Codec, EncodedRecord, RECORD_HEADER_LEN, RECORD_MAGIC};

/// The record kind byte of a delta record.
pub const DELTA_KIND: u8 = 4;
/// Length of the fixed `delta.v1` header (two digests and two sizes).
pub const DELTA_HEADER_LEN: usize = 2 * DIGEST_LEN + 8 + 8;
/// Largest base or target blob a delta may name (512 MiB): bounds the
/// memory needed to apply one.
pub const MAX_DELTA_BLOB: u64 = 512 << 20;
/// Largest `delta.v1` object (64 MiB).
pub const MAX_DELTA_LEN: usize = 64 << 20;
/// Largest delta record (header plus object).
pub const MAX_DELTA_RECORD_LEN: u64 = (RECORD_HEADER_LEN + MAX_DELTA_LEN) as u64;
/// Largest zstd window a delta frame may declare (2^31, zstd's maximum).
pub const MAX_WINDOW_LOG: u32 = 31;
/// zstd level publishers compute deltas at (as the M4b experiment's
/// `zstd -19 --long=31 --patch-from`).
pub const DELTA_ZSTD_LEVEL: i32 = 19;

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// Why a delta could not be computed, decoded or applied.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DeltaError {
    /// The input ends early.
    #[error("delta is truncated")]
    Truncated,
    /// A record that is not a raw delta record.
    #[error("not a delta record: {0}")]
    BadRecord(&'static str),
    /// The record's digest is not the BLAKE3 of its data.
    #[error("delta record digest mismatch")]
    DigestMismatch,
    /// The object is larger than [`MAX_DELTA_LEN`].
    #[error("delta of {0} bytes is too large")]
    TooLarge(u64),
    /// A base or target size out of range.
    #[error("delta {which} size {size} is out of range")]
    Size {
        /// "base" or "target".
        which: &'static str,
        /// The size.
        size: u64,
    },
    /// Base and target are the same blob.
    #[error("delta from a blob to itself")]
    SameBlob,
    /// The zstd frame is not acceptable.
    #[error("bad delta frame: {0}")]
    Frame(String),
    /// The base given to [`Delta::apply`] is not the delta's base.
    #[error("base is {got} bytes, the delta needs {expected}")]
    BaseMismatch {
        /// `base_size`.
        expected: u64,
        /// The given base's length.
        got: u64,
    },
    /// Decompression failed or produced the wrong length.
    #[error("applying delta: {0}")]
    Apply(String),
    /// The output does not hash to the target digest.
    #[error("delta output does not match the target digest")]
    TargetMismatch,
    /// Compression failed.
    #[error("computing delta: {0}")]
    Compute(String),
}

fn zerr(what: &str, code: usize) -> String {
    format!("{what}: {}", zstd_safe::get_error_name(code))
}

/// A `delta.v1` object: base and target blobs and the patch frame.
#[derive(Clone, PartialEq, Eq)]
pub struct Delta {
    base: BlobDigest,
    target: BlobDigest,
    base_size: u64,
    target_size: u64,
    frame: Vec<u8>,
}

impl fmt::Debug for Delta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Delta")
            .field("base", &self.base)
            .field("target", &self.target)
            .field("base_size", &self.base_size)
            .field("target_size", &self.target_size)
            .field("frame_len", &self.frame.len())
            .finish()
    }
}

fn check_size(which: &'static str, size: u64) -> Result<(), DeltaError> {
    if size == 0 || size > MAX_DELTA_BLOB {
        return Err(DeltaError::Size { which, size });
    }
    Ok(())
}

/// The zstd window log a delta from `base_len` to `target_len` bytes uses:
/// the window covers the whole base and target, so every byte of the base
/// stays reachable to the end of the target (at least 2^10).
pub fn window_log(base_len: u64, target_len: u64) -> u32 {
    let span = base_len.saturating_add(target_len).max(1);
    let log = 64 - (span - 1).leading_zeros();
    log.clamp(10, MAX_WINDOW_LOG)
}

/// Checks `frame` is one regular zstd frame spanning it, declaring
/// `target_size` bytes, without dictionary id, with a bounded window.
fn check_frame(frame: &[u8], target_size: u64) -> Result<(), DeltaError> {
    let bad = |s: String| DeltaError::Frame(s);
    if frame.get(..4) != Some(&ZSTD_MAGIC[..]) {
        return Err(bad("not a zstd frame".into()));
    }
    let h = match zstd_safe::get_frame_header(frame) {
        Ok(FrameHeaderStatus::Complete(h)) => h,
        Ok(FrameHeaderStatus::Incomplete { .. }) => return Err(DeltaError::Truncated),
        Err(code) => return Err(bad(zerr("frame header", code))),
    };
    if !matches!(h.frameType, FrameType::ZSTD_frame) {
        return Err(bad("skippable frame".into()));
    }
    if h.frameContentSize != target_size {
        return Err(bad(format!(
            "frame declares {} bytes, target is {target_size}",
            h.frameContentSize
        )));
    }
    if h.dictID != 0 {
        return Err(bad("frame names a dictionary".into()));
    }
    if h.windowSize > 1u64 << MAX_WINDOW_LOG {
        return Err(bad(format!("window of {} bytes", h.windowSize)));
    }
    match zstd_safe::find_frame_compressed_size(frame) {
        Ok(n) if n == frame.len() => Ok(()),
        Ok(_) => Err(bad("trailing bytes after the frame".into())),
        Err(code) => Err(bad(zerr("frame", code))),
    }
}

impl Delta {
    /// Computes the delta from `base` to `target` at zstd `level` (with
    /// long-distance matching and a window covering both, as
    /// `zstd --long --patch-from`).
    pub fn compute(base: &[u8], target: &[u8], level: i32) -> Result<Self, DeltaError> {
        let (base_size, target_size) = (base.len() as u64, target.len() as u64);
        check_size("base", base_size)?;
        check_size("target", target_size)?;
        let (bd, td) = (BlobDigest::of(base), BlobDigest::of(target));
        if bd == td {
            return Err(DeltaError::SameBlob);
        }
        let ce = |what: &'static str| move |code| DeltaError::Compute(zerr(what, code));
        let mut cctx = zstd_safe::CCtx::try_create()
            .ok_or_else(|| DeltaError::Compute("cannot create a zstd context".into()))?;
        let params = [
            CParameter::CompressionLevel(level),
            CParameter::WindowLog(window_log(base_size, target_size)),
            CParameter::EnableLongDistanceMatching(true),
            CParameter::ContentSizeFlag(true),
            CParameter::ChecksumFlag(false),
            CParameter::DictIdFlag(false),
        ];
        for p in params {
            cctx.set_parameter(p).map_err(ce("parameter"))?;
        }
        cctx.ref_prefix(base).map_err(ce("prefix"))?;
        let mut frame = Vec::with_capacity(zstd_safe::compress_bound(target.len()));
        cctx.compress2(&mut frame, target).map_err(ce("compress"))?;
        let d = Self {
            base: bd,
            target: td,
            base_size,
            target_size,
            frame,
        };
        if d.encoded_len() > MAX_DELTA_LEN {
            return Err(DeltaError::TooLarge(d.encoded_len() as u64));
        }
        Ok(d)
    }

    /// The base blob.
    pub fn base(&self) -> BlobDigest {
        self.base
    }

    /// The target blob.
    pub fn target(&self) -> BlobDigest {
        self.target
    }

    /// The base's size.
    pub fn base_size(&self) -> u64 {
        self.base_size
    }

    /// The target's size.
    pub fn target_size(&self) -> u64 {
        self.target_size
    }

    /// The zstd frame.
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Length of the `delta.v1` encoding.
    pub fn encoded_len(&self) -> usize {
        DELTA_HEADER_LEN + self.frame.len()
    }

    /// The `delta.v1` encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(self.base.as_bytes());
        out.extend_from_slice(self.target.as_bytes());
        out.extend_from_slice(&self.base_size.to_le_bytes());
        out.extend_from_slice(&self.target_size.to_le_bytes());
        out.extend_from_slice(&self.frame);
        out
    }

    /// The object's key: BLAKE3 of its encoding.
    pub fn digest(&self) -> Digest {
        Digest::of(&self.encode())
    }

    /// Decodes a `delta.v1` object, checking every header rule and the
    /// frame header (not the frame's content: see [`Delta::apply`]).
    pub fn decode(bytes: &[u8]) -> Result<Self, DeltaError> {
        if bytes.len() > MAX_DELTA_LEN {
            return Err(DeltaError::TooLarge(bytes.len() as u64));
        }
        let h = bytes.get(..DELTA_HEADER_LEN).ok_or(DeltaError::Truncated)?;
        let digest = |r: std::ops::Range<usize>| {
            Digest::try_from(&h[r])
                .map(BlobDigest::new)
                .map_err(|_| DeltaError::Truncated)
        };
        let u64_at = |at: usize| {
            h[at..at + 8]
                .try_into()
                .map(u64::from_le_bytes)
                .map_err(|_| DeltaError::Truncated)
        };
        let base = digest(0..DIGEST_LEN)?;
        let target = digest(DIGEST_LEN..2 * DIGEST_LEN)?;
        let base_size = u64_at(2 * DIGEST_LEN)?;
        let target_size = u64_at(2 * DIGEST_LEN + 8)?;
        if base == target {
            return Err(DeltaError::SameBlob);
        }
        check_size("base", base_size)?;
        check_size("target", target_size)?;
        let frame = &bytes[DELTA_HEADER_LEN..];
        check_frame(frame, target_size)?;
        Ok(Self {
            base,
            target,
            base_size,
            target_size,
            frame: frame.to_vec(),
        })
    }

    /// The delta's pack record: kind 4, stored raw (the object is already
    /// compressed), keyed by [`Delta::digest`].
    pub fn record(&self) -> EncodedRecord {
        let data = self.encode();
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let mut bytes = Vec::with_capacity(RECORD_HEADER_LEN + data.len());
        bytes.extend_from_slice(&RECORD_MAGIC);
        bytes.push(DELTA_KIND);
        bytes.extend_from_slice(Digest::of(&data).as_bytes());
        bytes.push(Codec::Raw as u8);
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&data);
        EncodedRecord {
            codec: Codec::Raw,
            raw_len: len,
            stored_len: len,
            bytes,
        }
    }

    /// Applies the delta to `base` and returns the target, verified: its
    /// BLAKE3 equals the target digest. Allocates exactly `target_size`
    /// bytes. The caller vouches that `base` is the base blob (a wrong
    /// base of the right size only yields a target mismatch).
    pub fn apply(&self, base: &[u8]) -> Result<Vec<u8>, DeltaError> {
        if base.len() as u64 != self.base_size {
            return Err(DeltaError::BaseMismatch {
                expected: self.base_size,
                got: base.len() as u64,
            });
        }
        let len = usize::try_from(self.target_size)
            .map_err(|_| DeltaError::Apply("target too large".into()))?;
        let ae = |what: &'static str| move |code| DeltaError::Apply(zerr(what, code));
        let mut dctx = zstd_safe::DCtx::try_create()
            .ok_or_else(|| DeltaError::Apply("cannot create a zstd context".into()))?;
        dctx.set_parameter(DParameter::WindowLogMax(MAX_WINDOW_LOG))
            .map_err(ae("parameter"))?;
        dctx.ref_prefix(base).map_err(ae("prefix"))?;
        let mut out = Vec::with_capacity(len);
        let n = dctx
            .decompress(&mut out, &self.frame)
            .map_err(ae("decompress"))?;
        if n != len || out.len() != len {
            return Err(DeltaError::Apply(format!(
                "decompressed {n} bytes, expected {len}"
            )));
        }
        if BlobDigest::of(&out) != self.target {
            return Err(DeltaError::TargetMismatch);
        }
        Ok(out)
    }
}

/// Parses and verifies the delta record at the start of `bytes`: magic,
/// kind 4, codec raw with equal lengths, at most [`MAX_DELTA_LEN`], digest
/// equal to BLAKE3 of the data, and a valid `delta.v1`. Returns the delta,
/// the record's digest and its total length.
pub fn parse_record(bytes: &[u8]) -> Result<(Delta, Digest, usize), DeltaError> {
    let h = bytes
        .get(..RECORD_HEADER_LEN)
        .ok_or(DeltaError::Truncated)?;
    if h[..4] != RECORD_MAGIC {
        return Err(DeltaError::BadRecord("bad magic"));
    }
    if h[4] != DELTA_KIND {
        return Err(DeltaError::BadRecord("kind is not 4"));
    }
    if h[37] != Codec::Raw as u8 {
        return Err(DeltaError::BadRecord("delta records are stored raw"));
    }
    let digest = Digest::try_from(&h[5..37]).map_err(|_| DeltaError::Truncated)?;
    let u32_at = |at: usize| {
        h[at..at + 4]
            .try_into()
            .map(u32::from_le_bytes)
            .map_err(|_| DeltaError::Truncated)
    };
    let (raw_len, stored_len) = (u32_at(38)?, u32_at(42)?);
    if raw_len != stored_len {
        return Err(DeltaError::BadRecord(
            "raw record with stored_len != raw_len",
        ));
    }
    let len = raw_len as usize;
    if len > MAX_DELTA_LEN {
        return Err(DeltaError::TooLarge(u64::from(raw_len)));
    }
    let data = bytes
        .get(RECORD_HEADER_LEN..RECORD_HEADER_LEN + len)
        .ok_or(DeltaError::Truncated)?;
    if Digest::of(data) != digest {
        return Err(DeltaError::DigestMismatch);
    }
    Ok((Delta::decode(data)?, digest, RECORD_HEADER_LEN + len))
}

/// The deltas of a published delta pack (M7c, the `push/delta-pack`
/// endpoint): a pack header with pack id 0, then delta records
/// ([`parse_record`]) back to back, with nothing after the last. Returns
/// each delta with its record's offset and length.
pub fn parse_delta_pack(bytes: &[u8]) -> Result<Vec<(Delta, u64, u32)>, DeltaError> {
    if crate::pack::parse_pack_header(bytes) != Some(0) {
        return Err(DeltaError::BadRecord("not a published pack"));
    }
    let mut out = Vec::new();
    let mut off = crate::pack::PACK_HEADER_LEN as usize;
    while off < bytes.len() {
        let (d, _, n) = parse_record(&bytes[off..])?;
        out.push((d, off as u64, n as u32));
        off += n;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(seed: u8, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        blake3::Hasher::new_keyed(&[seed; 32])
            .finalize_xof()
            .fill(&mut out);
        out
    }

    fn pair() -> (Vec<u8>, Vec<u8>) {
        let base = noise(1, 300_000);
        let mut target = base.clone();
        target[1000..1024].copy_from_slice(b"a hash-only rebuild here");
        target[250_000..250_016].copy_from_slice(&[0xab; 16]);
        (base, target)
    }

    #[test]
    fn round_trip_and_size() {
        let (base, target) = pair();
        let d = Delta::compute(&base, &target, 3).unwrap();
        assert!(d.encoded_len() < 1000, "{}", d.encoded_len());
        let enc = d.encode();
        let back = Delta::decode(&enc).unwrap();
        assert_eq!(back, d);
        assert_eq!(back.apply(&base).unwrap(), target);
        let rec = d.record();
        let (parsed, digest, n) = parse_record(&rec.bytes).unwrap();
        assert_eq!(
            (parsed, digest, n),
            (d.clone(), d.digest(), rec.bytes.len())
        );
        // Pack parsers of local stores never accept it.
        assert!(crate::pack::parse_header(&rec.bytes).is_err());
    }

    #[test]
    fn wrong_base_and_corruption() {
        let (base, target) = pair();
        let d = Delta::compute(&base, &target, 3).unwrap();
        let mut other = base.clone();
        other[5] ^= 1;
        assert_eq!(d.apply(&other), Err(DeltaError::TargetMismatch));
        assert!(matches!(
            d.apply(&base[1..]),
            Err(DeltaError::BaseMismatch { .. })
        ));
        let enc = d.encode();
        // Header rules.
        let mut same = enc.clone();
        same.copy_within(0..32, 32);
        assert_eq!(Delta::decode(&same), Err(DeltaError::SameBlob));
        let mut zero = enc.clone();
        zero[64..72].copy_from_slice(&0u64.to_le_bytes());
        assert!(matches!(Delta::decode(&zero), Err(DeltaError::Size { .. })));
        let mut size = enc.clone();
        size[72..80].copy_from_slice(&(target.len() as u64 + 1).to_le_bytes());
        assert!(matches!(Delta::decode(&size), Err(DeltaError::Frame(_))));
        let mut trailing = enc.clone();
        trailing.push(0);
        assert!(matches!(
            Delta::decode(&trailing),
            Err(DeltaError::Frame(_))
        ));
        assert!(Delta::decode(&enc[..enc.len() - 1]).is_err());
        assert_eq!(Delta::decode(&enc[..40]), Err(DeltaError::Truncated));
        // Record rules.
        let rec = d.record().bytes;
        let mut digest = rec.clone();
        digest[5] ^= 1;
        assert_eq!(parse_record(&digest), Err(DeltaError::DigestMismatch));
        let mut codec = rec.clone();
        codec[37] = 1;
        assert!(matches!(
            parse_record(&codec),
            Err(DeltaError::BadRecord(_))
        ));
        assert_eq!(
            parse_record(&rec[..rec.len() - 1]),
            Err(DeltaError::Truncated)
        );
    }

    #[test]
    fn rejects_equal_and_empty() {
        let b = noise(2, 100);
        assert_eq!(Delta::compute(&b, &b, 3), Err(DeltaError::SameBlob));
        assert!(matches!(
            Delta::compute(&b, b"", 3),
            Err(DeltaError::Size { .. })
        ));
    }

    #[test]
    fn window_log_covers_both() {
        assert_eq!(window_log(1, 1), 10);
        assert_eq!(window_log(1 << 20, 1 << 20), 21);
        assert_eq!(window_log((1 << 20) + 1, 1 << 20), 22);
        assert_eq!(window_log(MAX_DELTA_BLOB, MAX_DELTA_BLOB), 30);
        assert_eq!(window_log(u64::MAX, 1), MAX_WINDOW_LOG);
    }
}
