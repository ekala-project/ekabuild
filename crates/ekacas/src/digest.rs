//! BLAKE3 digests and their kind-safe wrappers.
//!
//! Every object in the store is addressed by plain (unkeyed, non-derived)
//! BLAKE3 over its canonical bytes (Decision 19). This matches the blob and
//! directory addresses of casita, snix and ekapkgs, so digests can be
//! exchanged with those systems as-is.

use std::fmt;
use std::str::FromStr;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER_PERMISSIVE};

/// Length of a BLAKE3 digest in bytes.
pub const DIGEST_LEN: usize = 32;

/// Prefix of the textual digest form.
pub const DIGEST_PREFIX: &str = "blake3-";

/// Errors from constructing or parsing a [`Digest`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DigestError {
    /// The raw input was not exactly [`DIGEST_LEN`] bytes.
    #[error("digest must be {DIGEST_LEN} bytes, got {0}")]
    InvalidLength(usize),
    /// The textual form did not start with [`DIGEST_PREFIX`].
    #[error("digest text must start with `{DIGEST_PREFIX}`")]
    MissingPrefix,
    /// The textual body was not valid unpadded base64url.
    #[error("invalid base64url digest body: {0}")]
    Base64(#[source] data_encoding::DecodeError),
    /// The input was not valid hexadecimal.
    #[error("invalid hex digest: {0}")]
    Hex(#[source] data_encoding::DecodeError),
}

/// A raw 32-byte BLAKE3 digest.
///
/// - Text form ([`Display`](fmt::Display) / [`FromStr`]): `blake3-` followed by
///   unpadded base64url, the same form casita uses.
/// - Hex form ([`Digest::to_hex`] / [`Digest::from_hex`]): 64 lowercase hex
///   characters, for sharded on-disk layouts and logs.
///
/// Ordering is lexicographic over the raw bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest([u8; DIGEST_LEN]);

impl Digest {
    /// Wraps raw digest bytes.
    pub const fn from_bytes(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }

    /// Plain BLAKE3 of `data`.
    pub fn of(data: &[u8]) -> Self {
        Self(*blake3::hash(data).as_bytes())
    }

    /// The raw digest bytes.
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }

    /// Whether a chunk with this digest is in the chunk sample
    /// (`docs/m6-design.md` §5; `research/orchestrator.md` §3.2): its first
    /// eight bytes, little-endian, are below `2⁶⁴ / k`. Every party samples
    /// the same digests, so samples of different stores can be compared.
    /// [`SAMPLE_DIVISOR`] is the `k` peers use.
    pub fn is_sampled(&self, k: u64) -> bool {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.0[..8]);
        let x = u64::from_le_bytes(b);
        // x < 2⁶⁴/k  ⇔  x ≤ ⌊(2⁶⁴ − 1)/k⌋ for integers.
        k != 0 && x <= u64::MAX / k
    }

    /// Lowercase hexadecimal encoding (64 characters).
    pub fn to_hex(&self) -> String {
        HEXLOWER_PERMISSIVE.encode(&self.0)
    }

    /// Parses a 64-character hex string (either case).
    pub fn from_hex(s: &str) -> Result<Self, DigestError> {
        let bytes = HEXLOWER_PERMISSIVE
            .decode(s.as_bytes())
            .map_err(DigestError::Hex)?;
        Self::try_from(bytes.as_slice())
    }
}

impl From<[u8; DIGEST_LEN]> for Digest {
    fn from(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }
}

impl From<blake3::Hash> for Digest {
    fn from(hash: blake3::Hash) -> Self {
        Self(*hash.as_bytes())
    }
}

impl TryFrom<&[u8]> for Digest {
    type Error = DigestError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        <[u8; DIGEST_LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| DigestError::InvalidLength(bytes.len()))
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(DIGEST_PREFIX)?;
        f.write_str(&BASE64URL_NOPAD.encode(&self.0))
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({self})")
    }
}

impl FromStr for Digest {
    type Err = DigestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let body = s
            .strip_prefix(DIGEST_PREFIX)
            .ok_or(DigestError::MissingPrefix)?;
        let bytes = BASE64URL_NOPAD
            .decode(body.as_bytes())
            .map_err(DigestError::Base64)?;
        Self::try_from(bytes.as_slice())
    }
}

macro_rules! kind_digest {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        ///
        /// It has the same bytes and text form as [`Digest`]; the separate type
        /// only stops a digest from being used for the wrong kind of object.
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Digest);

        impl $name {
            /// Labels `digest` as this kind. The caller vouches for the kind.
            pub const fn new(digest: Digest) -> Self {
                Self(digest)
            }

            /// Wraps raw digest bytes as this kind.
            pub const fn from_bytes(bytes: [u8; DIGEST_LEN]) -> Self {
                Self(Digest::from_bytes(bytes))
            }

            /// The untyped digest.
            pub const fn digest(&self) -> Digest {
                self.0
            }

            /// The raw digest bytes.
            pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
                self.0.as_bytes()
            }
        }

        impl From<$name> for Digest {
            fn from(d: $name) -> Digest {
                d.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl FromStr for $name {
            type Err = DigestError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                s.parse().map(Self)
            }
        }
    };
}

kind_digest! {
    /// Digest of a file blob: plain BLAKE3 of the complete file contents,
    /// regardless of whether the blob is stored chunked.
    BlobDigest
}

impl BlobDigest {
    /// The blob digest of `contents`.
    pub fn of(contents: &[u8]) -> Self {
        Self(Digest::of(contents))
    }
}

kind_digest! {
    /// Digest of a directory: plain BLAKE3 of its `directory.v1` encoding
    /// (see [`Directory::digest`](crate::Directory::digest)).
    DirectoryDigest
}

kind_digest! {
    /// Digest of one content-defined chunk of a blob: plain BLAKE3 of the
    /// chunk bytes (see [`crate::chunking`]).
    ChunkDigest
}

impl ChunkDigest {
    /// The chunk digest of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        Self(Digest::of(bytes))
    }
}

/// The chunk sample divisor `k` of [`Digest::is_sampled`] that peers use
/// (`docs/m6-design.md` §5, fixed in `PeerHello`): one chunk in 64.
pub const SAMPLE_DIVISOR: u64 = 64;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_rule() {
        let d = |b7: u8| {
            let mut b = [0xffu8; DIGEST_LEN];
            b[..7].fill(0xff);
            b[7] = b7;
            Digest::from_bytes(b)
        };
        // k = 64: 2⁶⁴/64 = 2⁵⁸, i.e. byte 7 (the most significant) < 4.
        assert!(d(3).is_sampled(SAMPLE_DIVISOR));
        assert!(!d(4).is_sampled(SAMPLE_DIVISOR));
        assert!(Digest::from_bytes([0; DIGEST_LEN]).is_sampled(SAMPLE_DIVISOR));
        assert!(d(0xff).is_sampled(1) && !d(0).is_sampled(0));
        let n = (0u32..64_000)
            .filter(|i| Digest::of(&i.to_le_bytes()).is_sampled(SAMPLE_DIVISOR))
            .count();
        assert!((800..1200).contains(&n), "{n}");
    }

    /// BLAKE3("") also pinned by casita at
    /// `casita:crates/casita/src/digest.rs:299` and
    /// `casita:crates/casita/tests/generic_encodings.rs:24`.
    const EMPTY_HEX: &str = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";

    #[test]
    fn empty_input_known_answer() {
        let d = Digest::of(b"");
        assert_eq!(d.to_hex(), EMPTY_HEX);
        assert_eq!(
            d.to_string(),
            "blake3-rxNJufX5oaagQE3qNtzJSZvLJcmtwRK3zJqTyuQfMmI"
        );
    }

    #[test]
    fn hello_known_answer() {
        // casita:crates/casita/tests/generic_encodings.rs:33-38
        assert_eq!(
            Digest::of(b"hello").to_hex(),
            "ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f"
        );
    }

    #[test]
    fn text_round_trip() {
        let d = Digest::of(b"x");
        let s = d.to_string();
        assert!(s.starts_with("blake3-"));
        assert_eq!(s.len(), 7 + 43);
        assert_eq!(s.parse::<Digest>().unwrap(), d);
        assert_eq!(
            s.parse::<BlobDigest>().unwrap(),
            BlobDigest::new(d),
            "kinds share the text form"
        );
    }

    #[test]
    fn hex_round_trip() {
        let d = Digest::of(b"x");
        assert_eq!(Digest::from_hex(&d.to_hex()).unwrap(), d);
        assert_eq!(Digest::from_hex(&d.to_hex().to_uppercase()).unwrap(), d);
    }

    #[test]
    fn parse_errors() {
        assert_eq!(
            "sha256-AAAA".parse::<Digest>(),
            Err(DigestError::MissingPrefix)
        );
        assert!(matches!(
            "blake3-!!".parse::<Digest>(),
            Err(DigestError::Base64(_))
        ));
        assert_eq!(
            "blake3-AAAA".parse::<Digest>(),
            Err(DigestError::InvalidLength(3))
        );
        // padded form is not accepted
        let padded = format!("{}=", Digest::of(b"x"));
        assert!(padded.parse::<Digest>().is_err());
        assert!(matches!(Digest::from_hex("zz"), Err(DigestError::Hex(_))));
        assert_eq!(Digest::from_hex("abcd"), Err(DigestError::InvalidLength(2)));
    }

    #[test]
    fn ordering_is_bytewise() {
        let a = Digest::from_bytes([0; 32]);
        let mut b = [0; 32];
        b[31] = 1;
        let c = Digest::from_bytes([0xff; 32]);
        assert!(a < Digest::from_bytes(b) && Digest::from_bytes(b) < c);
    }
}
