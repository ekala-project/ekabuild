//! Detached signatures (`<key-name>:<base64>`).
//!
//! Mirrors upstream `libutil/signature/local-keys.cc` (`Signature::parse`,
//! `Signature::to_string`) and the lenient Base64 decoder of
//! `libutil/base-n.cc`.

use std::fmt;
use std::str::FromStr;

use data_encoding::BASE64;

/// Error parsing a signature.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    #[error("signature is corrupt")]
    Corrupt,
    #[error("invalid character in Base64 string: '{0}'")]
    InvalidBase64Char(char),
}

/// A signature: the name of the signing key plus the raw signature bytes.
///
/// Ordered like upstream (`operator<=> = default`): by key name, then by the
/// raw bytes, *not* by the rendered string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Signature {
    pub key_name: String,
    pub sig: Vec<u8>,
}

impl Signature {
    /// Parse `<key-name>:<base64>`, as upstream `Signature::parse`: the key
    /// name must be non-empty and the decoded data must be non-empty.
    pub fn parse(s: &str) -> Result<Self, SignatureError> {
        let (name, data) = s.split_once(':').ok_or(SignatureError::Corrupt)?;
        if name.is_empty() {
            return Err(SignatureError::Corrupt);
        }
        let sig = base64_decode_lenient(data)?;
        if data.is_empty() || sig.is_empty() {
            return Err(SignatureError::Corrupt);
        }
        Ok(Self {
            key_name: name.to_owned(),
            sig,
        })
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.key_name, BASE64.encode(&self.sig))
    }
}

impl FromStr for Signature {
    type Err = SignatureError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Upstream's lenient Base64 decoder (`base64::decode`, `libutil/base-n.cc`):
/// stops at the first `=`, skips `\n`, tolerates missing padding and drops
/// left-over bits.
pub fn base64_decode_lenient(s: &str) -> Result<Vec<u8>, SignatureError> {
    let mut res = Vec::with_capacity(s.len() / 4 * 3 + 2);
    let mut d: u32 = 0;
    let mut bits: u32 = 0;
    for c in s.chars() {
        if c == '=' {
            break;
        }
        if c == '\n' {
            continue;
        }
        let digit = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            _ => return Err(SignatureError::InvalidBase64Char(c)),
        };
        bits += 6;
        d = (d << 6 | digit) & 0x00ff_ffff;
        if bits >= 8 {
            res.push(((d >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let s = Signature {
            key_name: "asdf".into(),
            sig: vec![0; 64],
        };
        let r = s.to_string();
        assert!(r.starts_with("asdf:AAAA") && r.ends_with("=="));
        assert_eq!(Signature::parse(&r).unwrap(), s);
        // Missing padding is tolerated.
        assert_eq!(Signature::parse(r.trim_end_matches('=')).unwrap(), s);
    }

    #[test]
    fn rejects() {
        for bad in ["", "nocolon", ":AAAA", "k:", "k:=", "k:A*AA"] {
            assert!(Signature::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn order_is_structural() {
        let a = Signature {
            key_name: "a".into(),
            sig: vec![1],
        };
        let b = Signature {
            key_name: "a-b".into(),
            sig: vec![1],
        };
        assert!(a < b);
        assert!(a.to_string() > b.to_string());
    }
}
