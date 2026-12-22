//! Hash algorithms and Nix's textual hash forms.
//!
//! Mirrors upstream `libutil/hash.cc`:
//!
//! - prefixed: `sha256:<base16|nix32|base64>` (encoding told apart by length)
//! - SRI: `sha256-<base64>`
//! - unprefixed with a known algorithm: `<base16|nix32|base64>`

use std::fmt;
use std::str::FromStr;

use data_encoding::{BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};

use crate::nix32;

/// A hash algorithm Nix knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashAlgo {
    Md5,
    Sha1,
    Sha256,
    Sha512,
    Blake3,
}

impl HashAlgo {
    /// Digest size in bytes.
    pub const fn size(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 | Self::Blake3 => 32,
            Self::Sha512 => 64,
        }
    }

    /// The name Nix prints, e.g. `sha256`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
            Self::Blake3 => "blake3",
        }
    }
}

impl fmt::Display for HashAlgo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for HashAlgo {
    type Err = HashError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "md5" => Self::Md5,
            "sha1" => Self::Sha1,
            "sha256" => Self::Sha256,
            "sha512" => Self::Sha512,
            "blake3" => Self::Blake3,
            _ => return Err(HashError::UnknownAlgo(s.to_owned())),
        })
    }
}

/// A textual hash encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashFormat {
    Base16,
    Nix32,
    Base64,
    /// `<algo>-<base64>`; always includes the algorithm.
    Sri,
}

/// Error parsing a hash.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HashError {
    #[error("unknown hash algorithm '{0}'")]
    UnknownAlgo(String),
    #[error("hash '{0}' does not include a type, nor is the type otherwise known from context")]
    MissingAlgo(String),
    #[error("hash '{hash}' should have type '{expected}'")]
    AlgoMismatch { hash: String, expected: HashAlgo },
    #[error("hash '{hash}' has wrong length for hash algorithm '{algo}'")]
    WrongLength { hash: String, algo: HashAlgo },
    #[error("invalid {format} encoding in hash '{hash}'")]
    Encoding { hash: String, format: &'static str },
}

/// A digest together with its algorithm.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash {
    algo: HashAlgo,
    // Invariant: `digest.len() == algo.size()`.
    digest: Box<[u8]>,
}

impl Hash {
    /// Build a hash from raw digest bytes; `None` if the length is wrong.
    pub fn from_digest(algo: HashAlgo, digest: &[u8]) -> Option<Self> {
        (digest.len() == algo.size()).then(|| Self {
            algo,
            digest: digest.into(),
        })
    }

    /// Hash `data` with `algo`.
    pub fn compute(algo: HashAlgo, data: &[u8]) -> Self {
        use sha2::Digest as _;
        let digest: Box<[u8]> = match algo {
            HashAlgo::Md5 => md5::Md5::digest(data).to_vec().into(),
            HashAlgo::Sha1 => sha1::Sha1::digest(data).to_vec().into(),
            HashAlgo::Sha256 => sha2::Sha256::digest(data).to_vec().into(),
            HashAlgo::Sha512 => sha2::Sha512::digest(data).to_vec().into(),
            HashAlgo::Blake3 => blake3::hash(data).as_bytes().to_vec().into(),
        };
        Self { algo, digest }
    }

    pub fn algo(&self) -> HashAlgo {
        self.algo
    }

    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// Parse `<algo>:<base16|nix32|base64>` or SRI `<algo>-<base64>`.
    pub fn parse_any_prefixed(s: &str) -> Result<Self, HashError> {
        parse_any_helper(s, |parsed| {
            parsed.ok_or_else(|| HashError::MissingAlgo(s.to_owned()))
        })
    }

    /// Parse a hash that may or may not carry its algorithm; if both the
    /// string and `algo` name one, they must agree.
    pub fn parse_any(s: &str, algo: Option<HashAlgo>) -> Result<Self, HashError> {
        parse_any_helper(s, |parsed| match (parsed, algo) {
            (None, None) => Err(HashError::MissingAlgo(s.to_owned())),
            (Some(p), Some(a)) if p != a => Err(HashError::AlgoMismatch {
                hash: s.to_owned(),
                expected: a,
            }),
            (Some(p), _) => Ok(p),
            (None, Some(a)) => Ok(a),
        })
    }

    /// Parse an unprefixed, non-SRI hash whose algorithm is known; the
    /// encoding is told apart by length.
    pub fn parse_non_sri_unprefixed(s: &str, algo: HashAlgo) -> Result<Self, HashError> {
        let format = format_from_len(s, algo)?;
        decode(s, s, algo, format)
    }

    /// Render in `format`, optionally prefixed with `<algo>:`. SRI always
    /// includes the algorithm (`<algo>-`).
    pub fn to_string_as(&self, format: HashFormat, include_algo: bool) -> String {
        let body = match format {
            HashFormat::Base16 => HEXLOWER.encode(&self.digest),
            HashFormat::Nix32 => nix32::encode(&self.digest),
            HashFormat::Base64 | HashFormat::Sri => BASE64.encode(&self.digest),
        };
        match (format, include_algo) {
            (HashFormat::Sri, _) => format!("{}-{body}", self.algo),
            (_, true) => format!("{}:{body}", self.algo),
            (_, false) => body,
        }
    }
}

/// `sha256:<nix32>`, the form Nix uses most.
impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_string_as(HashFormat::Nix32, true))
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({self})")
    }
}

fn base64_len(size: usize) -> usize {
    size.div_ceil(3) * 4
}

fn format_from_len(s: &str, algo: HashAlgo) -> Result<HashFormat, HashError> {
    let size = algo.size();
    if s.len() == size * 2 {
        Ok(HashFormat::Base16)
    } else if s.len() == nix32::encoded_len(size) {
        Ok(HashFormat::Nix32)
    } else if s.len() == base64_len(size) {
        Ok(HashFormat::Base64)
    } else {
        Err(HashError::WrongLength {
            hash: s.to_owned(),
            algo,
        })
    }
}

fn parse_any_helper(
    original: &str,
    resolve: impl FnOnce(Option<HashAlgo>) -> Result<HashAlgo, HashError>,
) -> Result<Hash, HashError> {
    let (parsed, rest, sri) = if let Some((a, r)) = original.split_once(':') {
        (Some(a.parse::<HashAlgo>()?), r, false)
    } else if let Some((a, r)) = original.split_once('-') {
        (Some(a.parse::<HashAlgo>()?), r, true)
    } else {
        (None, original, false)
    };
    let algo = resolve(parsed)?;
    let format = if sri {
        HashFormat::Sri
    } else {
        format_from_len(rest, algo)?
    };
    decode(original, rest, algo, format)
}

fn decode(original: &str, s: &str, algo: HashAlgo, format: HashFormat) -> Result<Hash, HashError> {
    let enc_err = |name| HashError::Encoding {
        hash: original.to_owned(),
        format: name,
    };
    let bytes = match format {
        HashFormat::Base16 => HEXLOWER_PERMISSIVE
            .decode(s.as_bytes())
            .map_err(|_| enc_err("base16"))?,
        HashFormat::Nix32 => nix32::decode(s, algo.size()).map_err(|_| enc_err("nix32"))?,
        HashFormat::Base64 => BASE64.decode(s.as_bytes()).map_err(|_| enc_err("base64"))?,
        HashFormat::Sri => BASE64.decode(s.as_bytes()).map_err(|_| enc_err("SRI"))?,
    };
    Hash::from_digest(algo, &bytes).ok_or_else(|| HashError::WrongLength {
        hash: original.to_owned(),
        algo,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "29fab7f33d89c0f3dae7d4a2e41fc264e125f01428e53b40e9941115a4a7f43c";
    const NIX32: &str = "0g7llyj1a4clx503pr982kq2bqb4q8gy98nlwzdg7h497prvgyi9";
    const B64: &str = "Kfq38z2JwPPa59Si5B/CZOEl8BQo5TtA6ZQRFaSn9Dw=";

    fn expected() -> Hash {
        Hash::from_digest(HashAlgo::Sha256, &HEXLOWER.decode(HEX.as_bytes()).unwrap()).unwrap()
    }

    #[test]
    fn parses_every_form() {
        for s in [
            format!("sha256:{HEX}"),
            format!("sha256:{NIX32}"),
            format!("sha256:{B64}"),
            format!("sha256-{B64}"),
        ] {
            assert_eq!(Hash::parse_any_prefixed(&s).unwrap(), expected(), "{s}");
        }
        for s in [HEX, NIX32, B64] {
            assert_eq!(
                Hash::parse_non_sri_unprefixed(s, HashAlgo::Sha256).unwrap(),
                expected()
            );
            assert_eq!(
                Hash::parse_any(s, Some(HashAlgo::Sha256)).unwrap(),
                expected()
            );
        }
    }

    #[test]
    fn renders() {
        let h = expected();
        assert_eq!(h.to_string(), format!("sha256:{NIX32}"));
        assert_eq!(h.to_string_as(HashFormat::Base16, false), HEX);
        assert_eq!(
            h.to_string_as(HashFormat::Sri, false),
            format!("sha256-{B64}")
        );
    }

    #[test]
    fn errors() {
        assert!(matches!(
            Hash::parse_any_prefixed(NIX32),
            Err(HashError::MissingAlgo(_))
        ));
        assert!(matches!(
            Hash::parse_any(&format!("sha1:{HEX}"), Some(HashAlgo::Sha256)),
            Err(HashError::AlgoMismatch { .. })
        ));
        assert!(matches!(
            Hash::parse_any_prefixed("sha256:abc"),
            Err(HashError::WrongLength { .. })
        ));
        assert!(matches!(
            Hash::parse_any_prefixed("crc32:abc"),
            Err(HashError::UnknownAlgo(_))
        ));
    }

    #[test]
    fn compute() {
        assert_eq!(
            Hash::compute(HashAlgo::Sha256, b"").to_string_as(HashFormat::Base16, false),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        for algo in [
            HashAlgo::Md5,
            HashAlgo::Sha1,
            HashAlgo::Sha512,
            HashAlgo::Blake3,
        ] {
            assert_eq!(Hash::compute(algo, b"x").digest().len(), algo.size());
        }
    }
}
