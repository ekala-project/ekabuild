//! Compression methods of binary-cache files and streaming decoders.
//!
//! Names follow upstream `nix:src/libutil/include/nix/util/compression-algo.hh`
//! (`NIX_FOR_EACH_COMPRESSION_ALGO`): every name upstream parses is accepted
//! here, so a narinfo naming an exotic method is not "corrupt". Decoding is
//! implemented for the methods binary caches use in practice (`none`, `xz`,
//! `bzip2`, `zstd`, `br`, `gzip`); the libarchive-only rest is reported as
//! [`CompressionError::Unsupported`] when a NAR would have to be decoded.
//!
//! All decoders are streaming [`Read`] adapters with bounded memory: the
//! largest buffer is the codec window (xz is capped at
//! [`XZ_MEM_LIMIT_KIB`], zstd at `2^`[`ZSTD_WINDOW_LOG_MAX`]). Concatenated
//! streams (pbzip2, pigz, multi-frame zstd, multi-stream xz) decode as one,
//! like libarchive does.

use std::fmt;
use std::io::{self, Read};
use std::str::FromStr;

/// Memory limit for the xz decoder (KiB). `xz -9` needs 64 MiB; larger
/// dictionaries are only produced by custom settings.
pub const XZ_MEM_LIMIT_KIB: u32 = 512 * 1024;

/// Largest zstd window accepted, as `log2(bytes)`. libarchive (upstream's
/// decoder) allows 31, so `zstd --long=31` NARs decode.
pub const ZSTD_WINDOW_LOG_MAX: u32 = 31;

/// A compression method (`CompressionAlgo`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Compression {
    None,
    Brotli,
    Bzip2,
    Compress,
    Grzip,
    Gzip,
    Lrzip,
    Lz4,
    Lzip,
    Lzma,
    Lzop,
    Xz,
    Zstd,
}

/// Error from [`Compression`] parsing or decoding.
#[derive(Debug, thiserror::Error)]
pub enum CompressionError {
    #[error("unknown compression method '{0}'")]
    Unknown(String),
    #[error("decompression of '{0}' is not supported")]
    Unsupported(Compression),
    #[error("failed to initialise {0} decompression: {1}")]
    Init(Compression, io::Error),
}

impl Compression {
    /// All methods, in upstream's order.
    pub const ALL: [Self; 13] = [
        Self::None,
        Self::Brotli,
        Self::Bzip2,
        Self::Compress,
        Self::Grzip,
        Self::Gzip,
        Self::Lrzip,
        Self::Lz4,
        Self::Lzip,
        Self::Lzma,
        Self::Lzop,
        Self::Xz,
        Self::Zstd,
    ];

    /// The name upstream prints (`showCompressionAlgo`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Brotli => "br",
            Self::Bzip2 => "bzip2",
            Self::Compress => "compress",
            Self::Grzip => "grzip",
            Self::Gzip => "gzip",
            Self::Lrzip => "lrzip",
            Self::Lz4 => "lz4",
            Self::Lzip => "lzip",
            Self::Lzma => "lzma",
            Self::Lzop => "lzop",
            Self::Xz => "xz",
            Self::Zstd => "zstd",
        }
    }

    /// `parseCompressionAlgo`: exact, case-sensitive names.
    pub fn parse(s: &str) -> Result<Self, CompressionError> {
        Self::ALL
            .into_iter()
            .find(|c| c.as_str() == s)
            .ok_or_else(|| CompressionError::Unknown(s.to_owned()))
    }

    /// Whether [`Compression::decoder`] supports this method.
    pub const fn can_decode(self) -> bool {
        matches!(
            self,
            Self::None | Self::Brotli | Self::Bzip2 | Self::Gzip | Self::Xz | Self::Zstd
        )
    }

    /// A streaming decoder reading compressed bytes from `r`.
    pub fn decoder<'a, R: Read + Send + 'a>(
        self,
        r: R,
    ) -> Result<Box<dyn Read + Send + 'a>, CompressionError> {
        Ok(match self {
            Self::None => Box::new(r),
            Self::Brotli => Box::new(brotli_decompressor::Decompressor::new(r, 64 * 1024)),
            Self::Bzip2 => Box::new(bzip2::read::MultiBzDecoder::new(r)),
            Self::Gzip => Box::new(flate2::read::MultiGzDecoder::new(r)),
            Self::Xz => Box::new(lzma_rust2::XzReader::new_mem_limit(
                r,
                true,
                XZ_MEM_LIMIT_KIB,
            )),
            Self::Zstd => {
                let mut d = zstd::stream::read::Decoder::new(r)
                    .map_err(|e| CompressionError::Init(self, e))?;
                d.window_log_max(ZSTD_WINDOW_LOG_MAX)
                    .map_err(|e| CompressionError::Init(self, e))?;
                Box::new(d)
            }
            other => return Err(CompressionError::Unsupported(other)),
        })
    }

    /// The method for an HTTP `Content-Encoding` value, if we can decode it.
    /// `identity` (and an absent header) is [`Compression::None`].
    pub fn from_content_encoding(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "identity" => Some(Self::None),
            "gzip" | "x-gzip" => Some(Self::Gzip),
            "br" => Some(Self::Brotli),
            "zstd" => Some(Self::Zstd),
            "xz" => Some(Self::Xz),
            "bzip2" => Some(Self::Bzip2),
            _ => None,
        }
    }
}

impl fmt::Display for Compression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Compression {
    type Err = CompressionError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Decode a whole (small) buffer, refusing output larger than `limit`.
pub fn decompress_bounded(
    method: Compression,
    data: &[u8],
    limit: u64,
) -> Result<Vec<u8>, io::Error> {
    let dec = method.decoder(data).map_err(io::Error::other)?;
    let mut out = Vec::new();
    dec.take(limit + 1).read_to_end(&mut out)?;
    if out.len() as u64 > limit {
        return Err(io::Error::other(format!(
            "decompressed data exceeds {limit} bytes"
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for c in Compression::ALL {
            assert_eq!(Compression::parse(c.as_str()).unwrap(), c);
        }
        assert!(Compression::parse("XZ").is_err());
        assert!(Compression::parse("").is_err());
        assert!(Compression::parse("brotli").is_err());
    }

    #[test]
    fn unsupported_methods_error() {
        for c in Compression::ALL {
            let r = c.decoder(&b""[..]);
            assert_eq!(r.is_ok(), c.can_decode(), "{c}");
        }
    }
}
