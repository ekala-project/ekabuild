//! Primitive encodings shared by every Nix protocol.
//!
//! Mirrors upstream `nix:src/libutil/serialise.cc` and
//! `nix:src/libutil/include/nix/util/serialise.hh`:
//!
//! - integers of any width are 8 bytes little-endian; on read, values above
//!   the target type's maximum are rejected (`readNum<T>`);
//! - `bool` is a `u64` that must be 0 or 1 (`readNum<bool>`);
//! - strings are a `u64` length, the bytes, and zero padding to a multiple
//!   of 8; non-zero padding is rejected (`readPadding`);
//! - framed streams are `u64` chunk lengths each followed by that many raw
//!   bytes (no padding), terminated by a zero length (`FramedSource`,
//!   `FramedSink`).
//!
//! Allocations are bounded: lengths are checked against a caller-supplied
//! maximum and buffers grow with the data actually read, never from an
//! untrusted length prefix.

use std::io::{self, Read, Write};

use crate::error::{Result, WireError};

/// Default cap on any single string read from the wire (64 MiB).
pub const DEFAULT_MAX_STRING_LEN: u64 = 64 << 20;

/// Read a raw little-endian `u64`.
pub fn read_u64<R: Read + ?Sized>(r: &mut R) -> Result<u64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

/// Write a raw little-endian `u64`.
pub fn write_u64<W: Write + ?Sized>(w: &mut W, n: u64) -> Result<()> {
    w.write_all(&n.to_le_bytes())?;
    Ok(())
}

/// `readNum<T>` with `T::max == max`.
pub fn read_num_max<R: Read + ?Sized>(r: &mut R, max: u64, ty: &'static str) -> Result<u64> {
    let n = read_u64(r)?;
    if n > max {
        return Err(WireError::IntegerTooLarge { value: n, ty });
    }
    Ok(n)
}

/// `readNum<uint8_t>`.
pub fn read_u8<R: Read + ?Sized>(r: &mut R) -> Result<u8> {
    Ok(read_num_max(r, u8::MAX.into(), "uint8_t")? as u8)
}

/// `readInt`, i.e. `readNum<unsigned int>`.
pub fn read_u32<R: Read + ?Sized>(r: &mut R) -> Result<u32> {
    Ok(read_num_max(r, u32::MAX.into(), "unsigned int")? as u32)
}

/// `readNum<int64_t>` / `readNum<time_t>` / `readLongLong`: values above
/// `i64::MAX` (i.e. negative numbers) are rejected.
pub fn read_i64<R: Read + ?Sized>(r: &mut R) -> Result<i64> {
    Ok(read_num_max(r, i64::MAX as u64, "int64_t")? as i64)
}

/// Write a signed number as its two's complement `u64`.
pub fn write_i64<W: Write + ?Sized>(w: &mut W, n: i64) -> Result<()> {
    write_u64(w, n as u64)
}

/// `readNum<bool>`: only 0 and 1 are accepted.
pub fn read_bool<R: Read + ?Sized>(r: &mut R) -> Result<bool> {
    Ok(read_num_max(r, 1, "bool")? == 1)
}

/// Write a `bool` as `u64` 0 or 1.
pub fn write_bool<W: Write + ?Sized>(w: &mut W, b: bool) -> Result<()> {
    write_u64(w, b.into())
}

fn padding(len: u64) -> usize {
    ((8 - len % 8) % 8) as usize
}

/// Read `len` bytes without trusting `len` for the allocation size.
fn read_exact_vec<R: Read + ?Sized>(r: &mut R, len: u64) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    Read::take(&mut *r, len).read_to_end(&mut buf)?;
    if (buf.len() as u64) != len {
        return Err(WireError::Truncated);
    }
    Ok(buf)
}

/// Read a length-prefixed, zero-padded byte string of at most `max` bytes
/// (`readString`, `serialise.cc`).
pub fn read_bytes<R: Read + ?Sized>(r: &mut R, max: u64) -> Result<Vec<u8>> {
    let len = read_u64(r)?;
    if len > max {
        return Err(WireError::StringTooLong { len, max });
    }
    let buf = read_exact_vec(r, len)?;
    let pad = padding(len);
    if pad > 0 {
        let mut zero = [0u8; 8];
        r.read_exact(&mut zero[..pad])?;
        if zero.iter().any(|&b| b != 0) {
            return Err(WireError::NonZeroPadding);
        }
    }
    Ok(buf)
}

/// Read a length-prefixed string that must be UTF-8.
pub fn read_string<R: Read + ?Sized>(r: &mut R, max: u64) -> Result<String> {
    String::from_utf8(read_bytes(r, max)?).map_err(|_| WireError::InvalidUtf8)
}

/// Read a length-prefixed human-readable text (a log line, an error
/// message, e.g. `BuildResult::errorMsg`, which carries the tail of a
/// builder's log): upstream's `std::string` is bytes, so invalid UTF-8
/// becomes U+FFFD instead of failing the connection.
pub fn read_text<R: Read + ?Sized>(r: &mut R, max: u64) -> Result<String> {
    Ok(String::from_utf8_lossy(&read_bytes(r, max)?).into_owned())
}

/// Write a length-prefixed, zero-padded byte string (`writeString`).
pub fn write_bytes<W: Write + ?Sized>(w: &mut W, data: &[u8]) -> Result<()> {
    write_u64(w, data.len() as u64)?;
    w.write_all(data)?;
    let pad = padding(data.len() as u64);
    if pad > 0 {
        w.write_all(&[0u8; 8][..pad])?;
    }
    Ok(())
}

/// Write a length-prefixed string.
pub fn write_string<W: Write + ?Sized>(w: &mut W, s: &str) -> Result<()> {
    write_bytes(w, s.as_bytes())
}

/// Read a collection length (`readNum<size_t>`).
pub fn read_len<R: Read + ?Sized>(r: &mut R) -> Result<u64> {
    read_u64(r)
}

/// Write a list of strings (`Strings` / `StringSet`).
pub fn write_strings<'a, W, I>(w: &mut W, items: I) -> Result<()>
where
    W: Write + ?Sized,
    I: IntoIterator<Item = &'a str>,
    I::IntoIter: ExactSizeIterator,
{
    let items = items.into_iter();
    write_u64(w, items.len() as u64)?;
    for s in items {
        write_string(w, s)?;
    }
    Ok(())
}

/// Read a list of strings, each at most `max` bytes.
pub fn read_strings<R: Read + ?Sized>(r: &mut R, max: u64) -> Result<Vec<String>> {
    let n = read_len(r)?;
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(read_string(r, max)?);
    }
    Ok(out)
}

/// Reads a framed stream (`FramedSource`, `serialise.hh`): `u64` chunk
/// lengths followed by raw bytes, terminated by a zero length.
///
/// Implements [`Read`]; after the terminator it reports end of file. Call
/// [`FramedReader::drain`] to skip the rest of the stream, as upstream does
/// on destruction.
#[derive(Debug)]
pub struct FramedReader<R> {
    inner: R,
    remaining: u64,
    eof: bool,
    max_frame: u64,
}

impl<R: Read> FramedReader<R> {
    /// Frames longer than `max_frame` are rejected.
    pub fn new(inner: R, max_frame: u64) -> Self {
        Self {
            inner,
            remaining: 0,
            eof: false,
            max_frame,
        }
    }

    /// Whether the terminating zero frame has been read.
    pub fn is_finished(&self) -> bool {
        self.eof
    }

    /// Skip to the end of the stream.
    pub fn drain(&mut self) -> Result<()> {
        io::copy(self, &mut io::sink())?;
        Ok(())
    }

    /// Read the whole remaining stream, failing if it exceeds `max_total`.
    pub fn read_to_end_bounded(&mut self, max_total: u64) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = self.read(&mut chunk)?;
            if n == 0 {
                return Ok(out);
            }
            if (out.len() + n) as u64 > max_total {
                return Err(WireError::StringTooLong {
                    len: (out.len() + n) as u64,
                    max: max_total,
                });
            }
            out.extend_from_slice(&chunk[..n]);
        }
    }

    /// Give back the underlying reader.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for FramedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.remaining == 0 {
            if self.eof {
                return Ok(0);
            }
            let mut len = [0u8; 8];
            self.inner.read_exact(&mut len)?;
            let len = u64::from_le_bytes(len);
            if len == 0 {
                self.eof = true;
                return Ok(0);
            }
            if len > self.max_frame {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("frame of {len} bytes exceeds limit {}", self.max_frame),
                ));
            }
            self.remaining = len;
        }
        let want = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Writes a framed stream (`FramedSink`). Each non-empty `write` call emits
/// one frame; [`FramedWriter::finish`] writes the terminator.
#[derive(Debug)]
pub struct FramedWriter<W: Write> {
    inner: W,
}

impl<W: Write> FramedWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner }
    }

    /// Write the zero-length terminator and return the inner writer.
    pub fn finish(mut self) -> Result<W> {
        write_u64(&mut self.inner, 0)?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for FramedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.inner.write_all(&(buf.len() as u64).to_le_bytes())?;
        self.inner.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Encode `data` as a complete framed stream with chunks of at most
/// `chunk_size` bytes.
pub fn write_framed<W: Write + ?Sized>(w: &mut W, data: &[u8], chunk_size: usize) -> Result<()> {
    for chunk in data.chunks(chunk_size.max(1)) {
        write_u64(w, chunk.len() as u64)?;
        w.write_all(chunk)?;
    }
    write_u64(w, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_layout() {
        let mut v = Vec::new();
        write_string(&mut v, "hi").unwrap();
        assert_eq!(v, [2, 0, 0, 0, 0, 0, 0, 0, b'h', b'i', 0, 0, 0, 0, 0, 0]);
        assert_eq!(read_string(&mut v.as_slice(), 2).unwrap(), "hi");
        assert!(matches!(
            read_string(&mut v.as_slice(), 1),
            Err(WireError::StringTooLong { .. })
        ));
        v[15] = 1;
        assert!(matches!(
            read_string(&mut v.as_slice(), 10),
            Err(WireError::NonZeroPadding)
        ));
    }

    #[test]
    fn numbers() {
        let mut v = Vec::new();
        write_u64(&mut v, 2).unwrap();
        assert!(read_bool(&mut v.as_slice()).is_err());
        write_i64(&mut v, -1).unwrap();
        let mut s = &v[8..];
        assert!(matches!(
            read_i64(&mut s),
            Err(WireError::IntegerTooLarge { .. })
        ));
        assert!(matches!(
            read_u64(&mut &[1u8, 2][..]),
            Err(WireError::Truncated)
        ));
    }

    #[test]
    fn huge_length_does_not_allocate() {
        let mut v = Vec::new();
        write_u64(&mut v, u64::MAX - 3).unwrap();
        assert!(matches!(
            read_bytes(&mut v.as_slice(), u64::MAX),
            Err(WireError::Truncated)
        ));
    }

    #[test]
    fn framed() {
        let mut v = Vec::new();
        write_framed(&mut v, b"hello world", 4).unwrap();
        let mut fr = FramedReader::new(v.as_slice(), 1 << 20);
        assert_eq!(fr.read_to_end_bounded(100).unwrap(), b"hello world");
        assert!(fr.is_finished());

        let mut fw = FramedWriter::new(Vec::new());
        fw.write_all(b"hello ").unwrap();
        fw.write_all(b"world").unwrap();
        let out = fw.finish().unwrap();
        let mut fr = FramedReader::new(out.as_slice(), 1 << 20);
        assert_eq!(fr.read_to_end_bounded(100).unwrap(), b"hello world");
    }
}
