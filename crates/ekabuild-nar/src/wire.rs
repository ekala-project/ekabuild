//! Low-level string framing (`nix:src/libutil/serialise.cc`).

use std::io::{Read, Write};

use crate::NarError;

/// Number of zero bytes after a string of `len` bytes.
pub(crate) fn padding_len(len: u64) -> usize {
    // `len % 8` is < 8, so the cast is lossless.
    ((8 - (len % 8)) % 8) as usize
}

pub(crate) fn read_u64<R: Read>(r: &mut R) -> Result<u64, NarError> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf).map_err(NarError::from_io)?;
    Ok(u64::from_le_bytes(buf))
}

/// Read and check the padding after a string of `len` bytes (`readPadding`).
pub(crate) fn read_padding<R: Read>(r: &mut R, len: u64) -> Result<(), NarError> {
    let n = padding_len(len);
    if n > 0 {
        let mut buf = [0u8; 8];
        r.read_exact(&mut buf[..n]).map_err(NarError::from_io)?;
        if buf[..n].iter().any(|&b| b != 0) {
            return Err(NarError::NonZeroPadding);
        }
    }
    Ok(())
}

/// Read a string of at most `max` bytes (`readString(source, max)`).
///
/// `max` is always one of the small caps in the crate root, so allocating
/// `len` bytes up front is bounded.
pub(crate) fn read_string<R: Read>(r: &mut R, max: u64) -> Result<Vec<u8>, NarError> {
    let len = read_u64(r)?;
    if len > max {
        return Err(NarError::StringTooLong);
    }
    // `len <= max <= NAR_MAX_TARGET`.
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf).map_err(NarError::from_io)?;
    read_padding(r, len)?;
    Ok(buf)
}

/// Write a framed string.
pub(crate) fn write_string<W: Write>(w: &mut W, s: &[u8]) -> Result<(), NarError> {
    write_strings(w, &[s])
}

/// Write several framed strings.
pub(crate) fn write_strings<W: Write>(w: &mut W, ss: &[&[u8]]) -> Result<(), NarError> {
    let mut buf = Vec::with_capacity(ss.iter().map(|s| 16 + s.len()).sum());
    for s in ss {
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
        buf.extend_from_slice(s);
        buf.resize(buf.len() + padding_len(s.len() as u64), 0);
    }
    w.write_all(&buf).map_err(NarError::from_io)
}

pub(crate) fn write_padding<W: Write>(w: &mut W, len: u64) -> Result<(), NarError> {
    let n = padding_len(len);
    if n > 0 {
        w.write_all(&[0u8; 8][..n]).map_err(NarError::from_io)?;
    }
    Ok(())
}
