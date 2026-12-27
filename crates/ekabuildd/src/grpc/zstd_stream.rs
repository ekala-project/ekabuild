//! The zstd streams of nix-grpc-store (`proto/nix_remote.proto`): every
//! direction of a call is one zstd stream cut into messages, each message
//! ending on a `ZSTD_e_flush` boundary so it decodes on its own.

use std::io::{self, Write};

use zstd::stream::raw::{Decoder, InBuffer, Operation, OutBuffer};

/// zstd level of what the front-end sends (as the local store's records).
const LEVEL: i32 = 3;

/// Largest piece [`Decompressor::feed`] hands on at once, however well
/// the input compresses.
pub(crate) const PIECE: usize = 256 << 10;

/// One outgoing stream.
pub(crate) struct Compressor(zstd::stream::write::Encoder<'static, Vec<u8>>);

impl Compressor {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self(zstd::stream::write::Encoder::new(Vec::new(), LEVEL)?))
    }

    /// Compresses `data` and flushes: the bytes of one message.
    pub(crate) fn chunk(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        self.0.write_all(data)?;
        self.0.flush()?;
        Ok(std::mem::take(self.0.get_mut()))
    }

    /// Ends the stream: the bytes of the last message.
    pub(crate) fn finish(self) -> io::Result<Vec<u8>> {
        self.0.finish()
    }
}

/// One incoming stream, decompressed in bounded pieces (a small message
/// may expand a lot).
pub(crate) struct Decompressor(Decoder<'static>);

impl Decompressor {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self(Decoder::new()?))
    }

    /// The next piece (at most [`PIECE`] bytes) of `input[*pos..]`
    /// decompressed, advancing `pos`; `None` once `input` is used up and
    /// nothing more is pending. Call until `None` for each message.
    pub(crate) fn piece(&mut self, input: &[u8], pos: &mut usize) -> io::Result<Option<Vec<u8>>> {
        let rest = input.get(*pos..).unwrap_or_default();
        let mut src = InBuffer::around(rest);
        let mut buf = vec![0u8; PIECE];
        let n = {
            let mut dst = OutBuffer::around(&mut buf[..]);
            self.0.run(&mut src, &mut dst)?;
            dst.pos()
        };
        let used = src.pos();
        *pos += used;
        if n == 0 {
            if *pos < input.len() && used > 0 {
                // Input left but no output: a frame header or skippable
                // data was consumed; go on.
                return self.piece(input, pos);
            }
            if *pos < input.len() {
                return Err(io::Error::other("zstd: the decoder made no progress"));
            }
            return Ok(None);
        }
        buf.truncate(n);
        Ok(Some(buf))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn round_trip_in_bounded_pieces() {
        let mut c = Compressor::new().unwrap();
        let a = c.chunk(&vec![0u8; 3 << 20]).unwrap();
        let b = c.chunk(b"tail").unwrap();
        let end = c.finish().unwrap();
        assert!(a.len() < 4096, "zeros compress");
        let mut d = Decompressor::new().unwrap();
        let mut got = Vec::new();
        let mut biggest = 0;
        for m in [&a, &b, &end] {
            let mut pos = 0;
            while let Some(p) = d.piece(m, &mut pos).unwrap() {
                biggest = biggest.max(p.len());
                got.extend_from_slice(&p);
            }
        }
        assert!(biggest <= PIECE);
        assert_eq!(got.len(), (3 << 20) + 4);
        assert_eq!(&got[3 << 20..], b"tail");
    }
}
