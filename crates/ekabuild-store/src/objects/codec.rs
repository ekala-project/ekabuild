//! Per-object zstd with thread-local contexts.

use std::cell::RefCell;
use std::io;

use super::Codec;

/// zstd level used for every object.
pub const ZSTD_LEVEL: i32 = 3;

thread_local! {
    static COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
    static DECOMPRESSOR: RefCell<Option<zstd::bulk::Decompressor<'static>>> =
        const { RefCell::new(None) };
}

/// Compresses `raw` at [`ZSTD_LEVEL`]. Returns `(Codec::Raw, None)` when
/// compression does not make the object smaller; the caller stores `raw`.
pub(crate) fn compress(raw: &[u8]) -> io::Result<(Codec, Option<Vec<u8>>)> {
    if raw.is_empty() {
        return Ok((Codec::Raw, None));
    }
    let out = COMPRESSOR.with(|c| -> io::Result<Vec<u8>> {
        let mut c = c.borrow_mut();
        let comp = match c.as_mut() {
            Some(comp) => comp,
            None => {
                let mut comp = zstd::bulk::Compressor::new(ZSTD_LEVEL)?;
                // The content size in the frame header lets readers check
                // `raw_len` before allocating.
                comp.set_parameter(zstd::zstd_safe::CParameter::ContentSizeFlag(true))?;
                comp.set_parameter(zstd::zstd_safe::CParameter::ChecksumFlag(false))?;
                c.insert(comp)
            }
        };
        comp.compress(raw)
    })?;
    if out.len() < raw.len() {
        Ok((Codec::Zstd, Some(out)))
    } else {
        Ok((Codec::Raw, None))
    }
}

/// Decompresses a zstd frame of at most `capacity` bytes.
pub(crate) fn decompress(stored: &[u8], capacity: usize) -> io::Result<Vec<u8>> {
    DECOMPRESSOR.with(|d| -> io::Result<Vec<u8>> {
        let mut d = d.borrow_mut();
        let dec = match d.as_mut() {
            Some(dec) => dec,
            None => d.insert(zstd::bulk::Decompressor::new()?),
        };
        dec.decompress(stored, capacity)
    })
}
