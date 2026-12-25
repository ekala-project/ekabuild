//! zstd framing shared by pack records, manifests and listings.
//!
//! Every zstd payload in ekacas formats is exactly **one** zstd frame with
//! the content size in its frame header. Decoders check the declared content
//! size against a cap *before* allocating, and require the frame to span the
//! whole input (no trailing frames, skippable frames or garbage). The
//! compressed bytes themselves are not canonical: any conforming encoder may
//! produce them, so canonicality is defined over the decompressed content.

use std::cell::RefCell;
use std::io;

/// zstd level used by ekacas encoders (pack records, manifests, listings).
pub const ZSTD_LEVEL: i32 = 3;

thread_local! {
    static COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
    /// A compressor at another level ([`compress_level`]), kept per thread
    /// with its level.
    static LEVEL_COMPRESSOR: RefCell<Option<(i32, zstd::bulk::Compressor<'static>)>> =
        const { RefCell::new(None) };
    static DECOMPRESSOR: RefCell<Option<zstd::bulk::Decompressor<'static>>> =
        const { RefCell::new(None) };
}

/// Why a zstd frame was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    /// The input is larger than the compressed-size cap.
    #[error("compressed input of {len} bytes exceeds the cap of {max}")]
    CompressedTooLarge {
        /// Input length.
        len: usize,
        /// Cap.
        max: usize,
    },
    /// The frame header does not declare a content size.
    #[error("zstd frame has no content size")]
    NoContentSize,
    /// The declared content size exceeds the cap (or the expected length).
    #[error("zstd frame declares {declared} bytes, allowed {max}")]
    ContentSize {
        /// Declared content size.
        declared: u64,
        /// The cap or the expected exact length.
        max: u64,
    },
    /// The input is not exactly one zstd frame.
    #[error("input is not exactly one zstd frame")]
    NotOneFrame,
    /// Decompression failed or produced a different length.
    #[error("zstd decompression failed: {0}")]
    Decompress(String),
}

/// One zstd frame of `raw` at [`ZSTD_LEVEL`], with the content size in the
/// header and no checksum.
pub(crate) fn compress(raw: &[u8]) -> io::Result<Vec<u8>> {
    COMPRESSOR.with(|c| -> io::Result<Vec<u8>> {
        let mut c = c.borrow_mut();
        let comp = match c.as_mut() {
            Some(comp) => comp,
            None => {
                let mut comp = zstd::bulk::Compressor::new(ZSTD_LEVEL)?;
                // The content size in the frame header lets readers check
                // lengths before allocating.
                comp.set_parameter(zstd::zstd_safe::CParameter::ContentSizeFlag(true))?;
                comp.set_parameter(zstd::zstd_safe::CParameter::ChecksumFlag(false))?;
                c.insert(comp)
            }
        };
        comp.compress(raw)
    })
}

/// As [`compress`] at zstd `level` (a publisher spending more CPU once for
/// fewer bytes on the wire; readers do not care which level was used).
pub(crate) fn compress_level(raw: &[u8], level: i32) -> io::Result<Vec<u8>> {
    if level == ZSTD_LEVEL {
        return compress(raw);
    }
    LEVEL_COMPRESSOR.with(|c| -> io::Result<Vec<u8>> {
        let mut c = c.borrow_mut();
        if c.as_ref().is_none_or(|(l, _)| *l != level) {
            let mut comp = zstd::bulk::Compressor::new(level)?;
            comp.set_parameter(zstd::zstd_safe::CParameter::ContentSizeFlag(true))?;
            comp.set_parameter(zstd::zstd_safe::CParameter::ChecksumFlag(false))?;
            *c = Some((level, comp));
        }
        match c.as_mut() {
            Some((_, comp)) => comp.compress(raw),
            None => Err(io::Error::other("no compressor")),
        }
    })
}

fn content_size(bytes: &[u8]) -> Result<u64, FrameError> {
    match zstd::zstd_safe::get_frame_content_size(bytes) {
        Ok(Some(n)) => Ok(n),
        Ok(None) => Err(FrameError::NoContentSize),
        Err(_) => Err(FrameError::NotOneFrame),
    }
}

fn one_frame(bytes: &[u8]) -> Result<(), FrameError> {
    match zstd::zstd_safe::find_frame_compressed_size(bytes) {
        Ok(n) if n == bytes.len() => Ok(()),
        _ => Err(FrameError::NotOneFrame),
    }
}

fn decompress_capped(bytes: &[u8], len: usize) -> Result<Vec<u8>, FrameError> {
    let raw = DECOMPRESSOR
        .with(|d| -> io::Result<Vec<u8>> {
            let mut d = d.borrow_mut();
            let dec = match d.as_mut() {
                Some(dec) => dec,
                None => d.insert(zstd::bulk::Decompressor::new()?),
            };
            dec.decompress(bytes, len)
        })
        .map_err(|e| FrameError::Decompress(e.to_string()))?;
    if raw.len() != len {
        return Err(FrameError::Decompress(format!(
            "decompressed {} bytes, expected {len}",
            raw.len()
        )));
    }
    Ok(raw)
}

/// Decompresses one frame that must declare exactly `len` bytes.
pub(crate) fn decompress_exact(bytes: &[u8], len: u32) -> Result<Vec<u8>, FrameError> {
    // Never let a (possibly corrupt) length drive a large allocation: the
    // frame must declare exactly `len` bytes of content.
    let declared = content_size(bytes)?;
    if declared != u64::from(len) {
        return Err(FrameError::ContentSize {
            declared,
            max: u64::from(len),
        });
    }
    one_frame(bytes)?;
    decompress_capped(bytes, len as usize)
}

/// Decompresses one frame of at most `max_compressed` bytes that declares
/// at most `max_raw` bytes of content.
pub(crate) fn decompress_bounded(
    bytes: &[u8],
    max_compressed: usize,
    max_raw: u64,
) -> Result<Vec<u8>, FrameError> {
    if bytes.len() > max_compressed {
        return Err(FrameError::CompressedTooLarge {
            len: bytes.len(),
            max: max_compressed,
        });
    }
    let declared = content_size(bytes)?;
    let len = usize::try_from(declared)
        .ok()
        .filter(|_| declared <= max_raw)
        .ok_or(FrameError::ContentSize {
            declared,
            max: max_raw,
        })?;
    one_frame(bytes)?;
    decompress_capped(bytes, len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_levels_decode_alike() {
        let raw = b"0123456789abcdef".repeat(4096);
        for level in [1, 3, 19] {
            let z = compress_level(&raw, level).unwrap();
            assert_eq!(decompress_exact(&z, raw.len() as u32).unwrap(), raw);
        }
    }

    #[test]
    fn round_trip_and_rejections() {
        let raw = b"hello hello hello hello hello hello".repeat(10);
        let z = compress(&raw).unwrap();
        assert_eq!(decompress_exact(&z, raw.len() as u32).unwrap(), raw);
        assert_eq!(
            decompress_bounded(&z, z.len(), raw.len() as u64).unwrap(),
            raw
        );
        assert!(matches!(
            decompress_exact(&z, raw.len() as u32 + 1),
            Err(FrameError::ContentSize { .. })
        ));
        assert!(matches!(
            decompress_bounded(&z, z.len(), raw.len() as u64 - 1),
            Err(FrameError::ContentSize { .. })
        ));
        assert!(matches!(
            decompress_bounded(&z, z.len() - 1, u64::MAX),
            Err(FrameError::CompressedTooLarge { .. })
        ));
        let mut two = z.clone();
        two.extend_from_slice(&z);
        assert_eq!(
            decompress_bounded(&two, usize::MAX, u64::MAX),
            Err(FrameError::NotOneFrame)
        );
        let mut trailing = z.clone();
        trailing.push(0);
        assert_eq!(
            decompress_exact(&trailing, raw.len() as u32),
            Err(FrameError::NotOneFrame)
        );
        assert!(decompress_exact(&z[..z.len() - 1], raw.len() as u32).is_err());
        assert!(decompress_exact(b"", 0).is_err());
    }
}
