//! Ed25519 signing keys and detached signatures, in Nix's textual forms.
//!
//! These are the key types of `ekabuild-subst` (which re-exports them),
//! moved here so that `CASSig` signing ([`crate::fingerprint`]) can live in
//! `ekacas` without `ekacas` depending on any other ekabuild crate.
//!
//! Mirrors upstream:
//! - `nix:src/libutil/signature/local-keys.cc`: `<name>:<base64>` keys, a
//!   64-byte secret key (seed ‖ public key, libsodium layout), a 32-byte
//!   public key, and `Signature::parse`/`to_string`; verification only
//!   succeeds for a signature whose key name matches;
//! - `nix:src/libutil/base-n.cc`: the lenient Base64 decoder.

use std::fmt;
use std::str::FromStr;

use data_encoding::BASE64;
use ed25519_dalek::{Signer as _, SigningKey, Verifier as _, VerifyingKey};

/// `crypto_sign_SEEDBYTES`.
pub const SEED_BYTES: usize = 32;
/// `crypto_sign_PUBLICKEYBYTES`.
pub const PUBLIC_KEY_BYTES: usize = 32;
/// `crypto_sign_SECRETKEYBYTES`: seed followed by the public key.
pub const SECRET_KEY_BYTES: usize = SEED_BYTES + PUBLIC_KEY_BYTES;
/// `crypto_sign_BYTES`.
pub const SIGNATURE_BYTES: usize = 64;

/// Error parsing a key or a signature.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyError {
    /// Not `<name>:<base64>` with both parts non-empty.
    #[error("key is corrupt")]
    CorruptKey,
    /// The public key is not 32 bytes or not a valid point.
    #[error("public key is not valid")]
    BadPublicKey,
    /// The secret key is not 64 bytes.
    #[error("secret key is not valid")]
    BadSecretKey,
    /// Not a valid `<name>:<base64>` signature.
    #[error("signature is corrupt")]
    CorruptSignature,
}

/// Upstream's lenient Base64 decoder (`base64::decode`,
/// `nix:src/libutil/base-n.cc`): stops at the first `=`, skips `\n`,
/// tolerates missing padding and drops left-over bits. Returns `None` on
/// any other character.
pub fn base64_decode_lenient(s: &str) -> Option<Vec<u8>> {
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
            _ => return None,
        };
        bits += 6;
        d = (d << 6 | digit) & 0x00ff_ffff;
        if bits >= 8 {
            res.push(((d >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    Some(res)
}

/// `parseColonBase64`: a non-empty name, `:`, non-empty Base64 data.
fn parse_colon_base64(s: &str) -> Option<(String, Vec<u8>)> {
    let (name, data) = s.split_once(':')?;
    if name.is_empty() || data.is_empty() {
        return None;
    }
    let bytes = base64_decode_lenient(data)?;
    if bytes.is_empty() {
        return None;
    }
    Some((name.to_owned(), bytes))
}

/// A detached signature: the signing key's name and the raw signature
/// bytes. Text form `<key-name>:<base64>` (padded standard Base64).
///
/// Ordered like upstream (`operator<=> = default`): by key name, then by
/// the raw bytes, *not* by the rendered string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Signature {
    /// Name of the signing key.
    pub key_name: String,
    /// Raw signature bytes (64 for Ed25519).
    pub sig: Vec<u8>,
}

impl Signature {
    /// Parses `<key-name>:<base64>` as upstream `Signature::parse`: the key
    /// name and the decoded data must be non-empty. The Base64 decoding is
    /// lenient, so several strings parse to one signature;
    /// [`Display`](fmt::Display) gives the canonical one.
    pub fn parse(s: &str) -> Result<Self, KeyError> {
        let (key_name, sig) = parse_colon_base64(s).ok_or(KeyError::CorruptSignature)?;
        Ok(Self { key_name, sig })
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.key_name, BASE64.encode(&self.sig))
    }
}

impl FromStr for Signature {
    type Err = KeyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// An Ed25519 public key with its name (`PublicKey`).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// Key name.
    pub name: String,
    key: VerifyingKey,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_string_repr())
    }
}

impl PublicKey {
    /// Parses `<name>:<base64 of 32 bytes>`.
    pub fn parse(s: &str) -> Result<Self, KeyError> {
        let (name, bytes) = parse_colon_base64(s).ok_or(KeyError::CorruptKey)?;
        let arr: [u8; PUBLIC_KEY_BYTES] = bytes.try_into().map_err(|_| KeyError::BadPublicKey)?;
        let key = VerifyingKey::from_bytes(&arr).map_err(|_| KeyError::BadPublicKey)?;
        Ok(Self { name, key })
    }

    /// The raw 32 key bytes.
    pub fn bytes(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.key.to_bytes()
    }

    /// `<name>:<base64>`.
    pub fn to_string_repr(&self) -> String {
        format!("{}:{}", self.name, BASE64.encode(&self.key.to_bytes()))
    }

    /// `verifyDetached`: the signature names this key and verifies.
    pub fn verify(&self, data: &[u8], sig: &Signature) -> bool {
        sig.key_name == self.name && self.verify_anon(data, &sig.sig)
    }

    /// `verifyDetachedAnon`: `sig` verifies over `data`, whatever its key
    /// name. Upstream throws on a signature that is not 64 bytes; here it
    /// simply does not verify.
    pub fn verify_anon(&self, data: &[u8], sig: &[u8]) -> bool {
        let Ok(arr) = <[u8; SIGNATURE_BYTES]>::try_from(sig) else {
            return false;
        };
        let sig = ed25519_dalek::Signature::from_bytes(&arr);
        self.key.verify(data, &sig).is_ok()
    }
}

/// An Ed25519 secret key with its name (`SecretKey`).
#[derive(Clone)]
pub struct SecretKey {
    /// Key name.
    pub name: String,
    signing: SigningKey,
    /// The public half as stored in the key (upstream does not check that
    /// it matches the seed).
    public: [u8; PUBLIC_KEY_BYTES],
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey({}:<redacted>)", self.name)
    }
}

impl SecretKey {
    /// Parses `<name>:<base64 of seed ‖ public key>` (64 bytes).
    pub fn parse(s: &str) -> Result<Self, KeyError> {
        let (name, bytes) = parse_colon_base64(s).ok_or(KeyError::CorruptKey)?;
        if bytes.len() != SECRET_KEY_BYTES {
            return Err(KeyError::BadSecretKey);
        }
        let mut seed = [0u8; SEED_BYTES];
        seed.copy_from_slice(&bytes[..SEED_BYTES]);
        let mut public = [0u8; PUBLIC_KEY_BYTES];
        public.copy_from_slice(&bytes[SEED_BYTES..]);
        Ok(Self {
            name,
            signing: SigningKey::from_bytes(&seed),
            public,
        })
    }

    /// A key from a 32-byte seed (what `nix key generate-secret` draws at
    /// random); the public half is derived.
    pub fn from_seed(name: &str, seed: &[u8; SEED_BYTES]) -> Self {
        let signing = SigningKey::from_bytes(seed);
        let public = signing.verifying_key().to_bytes();
        Self {
            name: name.to_owned(),
            signing,
            public,
        }
    }

    /// `<name>:<base64>` as written to a key file.
    pub fn to_string_repr(&self) -> String {
        let mut b = self.signing.to_bytes().to_vec();
        b.extend_from_slice(&self.public);
        format!("{}:{}", self.name, BASE64.encode(&b))
    }

    /// `toPublicKey`: the stored public half.
    pub fn to_public_key(&self) -> Result<PublicKey, KeyError> {
        PublicKey::parse(&format!("{}:{}", self.name, BASE64.encode(&self.public)))
    }

    /// `signDetached`.
    pub fn sign(&self, data: &[u8]) -> Signature {
        Signature {
            key_name: self.name.clone(),
            sig: self.signing.sign(data).to_bytes().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8032 §7.1 test 3, the vector upstream's `local_keys` test uses.
    #[test]
    fn rfc8032_vector() {
        let hex = data_encoding::HEXLOWER;
        let seed = hex
            .decode(b"833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42")
            .unwrap();
        let pk = hex
            .decode(b"ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf")
            .unwrap();
        let msg = hex
            .decode(
                b"ddaf35a193617abacc417349ae204131\
            12e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd\
            454d4423643ce80e2a9ac94fa54ca49f",
            )
            .unwrap();
        let expected = hex
            .decode(
                b"dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589\
                09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
            )
            .unwrap();
        let mut sk_bytes = seed.clone();
        sk_bytes.extend_from_slice(&pk);
        let sk = SecretKey::parse(&format!("test:{}", BASE64.encode(&sk_bytes))).unwrap();
        let sig = sk.sign(&msg);
        assert_eq!(sig.key_name, "test");
        assert_eq!(sig.sig, expected);
        let pubk = sk.to_public_key().unwrap();
        assert_eq!(pubk.bytes().to_vec(), pk);
        assert!(pubk.verify(&msg, &sig));
        assert!(!pubk.verify(b"other", &sig));
        let renamed = Signature {
            key_name: "x".into(),
            ..sig.clone()
        };
        assert!(!pubk.verify(&msg, &renamed));
        assert!(pubk.verify_anon(&msg, &renamed.sig));
        assert!(!pubk.verify_anon(&msg, &renamed.sig[..63]));
        assert_eq!(
            SecretKey::parse(&sk.to_string_repr())
                .unwrap()
                .to_string_repr(),
            sk.to_string_repr()
        );
        assert_eq!(PublicKey::parse(&pubk.to_string_repr()).unwrap(), pubk);
    }

    #[test]
    fn key_parse_errors() {
        assert_eq!(PublicKey::parse("nocolon"), Err(KeyError::CorruptKey));
        assert_eq!(PublicKey::parse(":AAAA"), Err(KeyError::CorruptKey));
        assert_eq!(PublicKey::parse("k:"), Err(KeyError::CorruptKey));
        assert_eq!(PublicKey::parse("k:A*AA"), Err(KeyError::CorruptKey));
        assert_eq!(PublicKey::parse("k:AAAA"), Err(KeyError::BadPublicKey));
        assert_eq!(
            SecretKey::parse(&format!("k:{}", BASE64.encode(&[0; 32]))).err(),
            Some(KeyError::BadSecretKey)
        );
        assert!(
            PublicKey::parse("cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=")
                .is_ok()
        );
    }

    #[test]
    fn signature_text() {
        let s = Signature {
            key_name: "asdf".into(),
            sig: vec![0; 64],
        };
        let r = s.to_string();
        assert!(r.starts_with("asdf:AAAA") && r.ends_with("=="));
        assert_eq!(Signature::parse(&r).unwrap(), s);
        assert_eq!(Signature::parse(r.trim_end_matches('=')).unwrap(), s);
        for bad in ["", "nocolon", ":AAAA", "k:", "k:=", "k:A*AA"] {
            assert_eq!(
                Signature::parse(bad),
                Err(KeyError::CorruptSignature),
                "{bad:?}"
            );
        }
    }
}
