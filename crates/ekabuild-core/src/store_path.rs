//! Store paths and store directories.
//!
//! Mirrors upstream `libstore/path.cc`. A store path is identified by its
//! base name `<32-char nix32 hash>-<name>`; the store directory is a
//! property of the store, not of the path.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use crate::content_address::ContentAddressMethod;
use crate::hash::{Hash, HashAlgo, HashFormat};
use crate::nix32;

/// Length of the hash part of a store path base name (160 bits in nix32).
pub const HASH_LEN: usize = 32;
/// Number of bytes the hash part decodes to.
pub const HASH_BYTES: usize = 20;
/// Maximum length of the name part, so that `/nix/store/<base name>` fits in
/// 255 bytes.
pub const MAX_NAME_LEN: usize = 211;

/// Error validating a store path or store path name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StorePathError {
    #[error("'{0}' is too short to be a valid store path basename")]
    TooShort(String),
    #[error("store path basename '{0}' contains illegal base-32 character '{1}'")]
    BadHashChar(String, char),
    #[error("'{0}' can't name a store path because the hash part is not followed by a '-'")]
    NoDash(String),
    #[error("name must not be empty")]
    EmptyName,
    #[error("name '{0}' must be no longer than {MAX_NAME_LEN} characters")]
    NameTooLong(String),
    #[error("name '{0}' is not valid")]
    InvalidName(String),
    #[error("name '{0}' contains illegal character '{1}'")]
    BadNameChar(String, char),
    #[error("path '{0}' is not in the store directory '{1}'")]
    NotInStore(String, String),
}

/// Validate a store path name exactly as upstream `checkName` does.
pub fn check_name(name: &str) -> Result<(), StorePathError> {
    if name.is_empty() {
        return Err(StorePathError::EmptyName);
    }
    if name.len() > MAX_NAME_LEN {
        return Err(StorePathError::NameTooLong(name.to_owned()));
    }
    // "." and "..", alone or as the first dash-separated component.
    let first = name.split('-').next().unwrap_or(name);
    if first == "." || first == ".." {
        return Err(StorePathError::InvalidName(name.to_owned()));
    }
    if let Some(c) = name
        .chars()
        .find(|&c| !(c.is_ascii_alphanumeric() || "+-._?=".contains(c)))
    {
        return Err(StorePathError::BadNameChar(name.to_owned(), c));
    }
    Ok(())
}

/// A validated store path base name, ordered like upstream (by base name).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StorePath {
    base_name: Box<str>,
}

impl StorePath {
    /// Parse a base name `<hash>-<name>`.
    pub fn from_base_name(base_name: &str) -> Result<Self, StorePathError> {
        if base_name.len() < HASH_LEN + 1 {
            return Err(StorePathError::TooShort(base_name.to_owned()));
        }
        // Check bytes before slicing, so multi-byte UTF-8 can't panic.
        if let Some(&c) = base_name.as_bytes()[..HASH_LEN]
            .iter()
            .find(|&&c| !nix32::ALPHABET.contains(&c))
        {
            return Err(StorePathError::BadHashChar(
                base_name.to_owned(),
                char::from(c),
            ));
        }
        if base_name.as_bytes()[HASH_LEN] != b'-' {
            return Err(StorePathError::NoDash(base_name.to_owned()));
        }
        check_name(&base_name[HASH_LEN + 1..])?;
        Ok(Self {
            base_name: base_name.into(),
        })
    }

    /// Build from a 20-byte hash and a name.
    pub fn from_parts(hash: &[u8; HASH_BYTES], name: &str) -> Result<Self, StorePathError> {
        check_name(name)?;
        Ok(Self {
            base_name: format!("{}-{name}", nix32::encode(hash)).into(),
        })
    }

    pub fn base_name(&self) -> &str {
        &self.base_name
    }

    /// The 32-character nix32 hash part.
    pub fn hash_part(&self) -> &str {
        &self.base_name[..HASH_LEN]
    }

    /// The decoded 20-byte hash.
    pub fn hash_bytes(&self) -> [u8; HASH_BYTES] {
        let v = nix32::decode(self.hash_part(), HASH_BYTES)
            .expect("hash part validated at construction");
        let mut out = [0u8; HASH_BYTES];
        out.copy_from_slice(&v);
        out
    }

    pub fn name(&self) -> &str {
        &self.base_name[HASH_LEN + 1..]
    }

    /// Whether this is a derivation (`.drv`).
    pub fn is_derivation(&self) -> bool {
        self.name().ends_with(".drv")
    }
}

impl fmt::Display for StorePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.base_name)
    }
}

impl fmt::Debug for StorePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StorePath({})", self.base_name)
    }
}

impl FromStr for StorePath {
    type Err = StorePathError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_base_name(s)
    }
}

/// A store directory such as `/nix/store`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StoreDir(Box<str>);

impl Default for StoreDir {
    fn default() -> Self {
        Self("/nix/store".into())
    }
}

impl StoreDir {
    /// `dir` must be absolute and have no trailing slash; it is used verbatim.
    pub fn new(dir: &str) -> Self {
        Self(dir.trim_end_matches('/').into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Parse `<storeDir>/<base name>` exactly (no subpaths), as upstream
    /// `parseStorePath`.
    pub fn parse_path(&self, path: &str) -> Result<StorePath, StorePathError> {
        let rest = path
            .strip_prefix(&*self.0)
            .and_then(|r| r.strip_prefix('/'))
            .filter(|r| !r.contains('/'))
            .ok_or_else(|| StorePathError::NotInStore(path.to_owned(), self.0.to_string()))?;
        StorePath::from_base_name(rest)
    }

    /// Render the full path of `path` in this store.
    pub fn display(&self, path: &StorePath) -> String {
        format!("{}/{}", self.0, path.base_name)
    }
}

/// Error computing a store path (`makeFixedOutputPath` and friends).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MakeStorePathError {
    /// The name in magenta, as upstream's `HintFmt` bakes it into the
    /// message (`nix:src/libstore/store-dir-config.cc`, concern 274).
    #[error(
        "fixed output derivation '\x1b[35;1m{0}\x1b[0m' is not allowed to refer to other store paths.\nYou may need to use the 'unsafeDiscardReferences' derivation attribute, see the manual for more details."
    )]
    ReferencesNotAllowed(String),
    #[error("Git file ingestion must use SHA-1 or SHA-256 hash, but instead using: {0}")]
    BadGitAlgo(HashAlgo),
    #[error("text-hashed store objects must use SHA-256, but instead using: {0}")]
    BadTextAlgo(HashAlgo),
    #[error("text-hashed store objects cannot refer to themselves")]
    TextSelfReference,
    #[error(transparent)]
    StorePath(#[from] StorePathError),
}

/// XOR-fold a digest down to `new_size` bytes (upstream `compressHash`,
/// `libutil/hash.cc`).
pub fn compress_hash(digest: &[u8], new_size: usize) -> Vec<u8> {
    let mut out = vec![0u8; new_size];
    if new_size == 0 {
        return out;
    }
    for (i, b) in digest.iter().enumerate() {
        out[i % new_size] ^= b;
    }
    out
}

impl StoreDir {
    /// `makeStorePath` (`nix:src/libstore/store-dir-config.cc`): the path for
    /// `"<type>:<hash as sha256:base16>:<storeDir>:<name>"`.
    pub fn make_store_path(
        &self,
        path_type: &str,
        hash: &Hash,
        name: &str,
    ) -> Result<StorePath, StorePathError> {
        let s = format!(
            "{path_type}:{}:{}:{name}",
            hash.to_string_as(HashFormat::Base16, true),
            self.0
        );
        let h = Hash::compute(HashAlgo::Sha256, s.as_bytes());
        let mut out = [0u8; HASH_BYTES];
        out.copy_from_slice(&compress_hash(h.digest(), HASH_BYTES));
        StorePath::from_parts(&out, name)
    }

    /// `makeType`: append each reference (full path) and `:self`.
    fn make_type(&self, mut ty: String, others: &BTreeSet<StorePath>, self_ref: bool) -> String {
        for r in others {
            ty.push(':');
            ty.push_str(&self.display(r));
        }
        if self_ref {
            ty.push_str(":self");
        }
        ty
    }

    /// `makeFixedOutputPath` (`nix:src/libstore/store-dir-config.cc`) for a
    /// non-text content address. `method` must not be
    /// [`ContentAddressMethod::Text`]; use [`StoreDir::make_text_path`].
    pub fn make_fixed_output_path(
        &self,
        name: &str,
        method: ContentAddressMethod,
        hash: &Hash,
        others: &BTreeSet<StorePath>,
        self_ref: bool,
    ) -> Result<StorePath, MakeStorePathError> {
        if method == ContentAddressMethod::Text {
            return self.make_text_path(name, hash, others, self_ref);
        }
        if method == ContentAddressMethod::Git
            && !matches!(hash.algo(), HashAlgo::Sha1 | HashAlgo::Sha256)
        {
            return Err(MakeStorePathError::BadGitAlgo(hash.algo()));
        }
        if hash.algo() == HashAlgo::Sha256 && method == ContentAddressMethod::NixArchive {
            let ty = self.make_type("source".to_owned(), others, self_ref);
            return Ok(self.make_store_path(&ty, hash, name)?);
        }
        if !others.is_empty() || self_ref {
            return Err(MakeStorePathError::ReferencesNotAllowed(name.to_owned()));
        }
        let payload = format!(
            "fixed:out:{}{}:",
            method.legacy_prefix(),
            hash.to_string_as(HashFormat::Base16, true)
        );
        let digest = Hash::compute(HashAlgo::Sha256, payload.as_bytes());
        Ok(self.make_store_path("output:out", &digest, name)?)
    }

    /// The text-hashed case of `makeFixedOutputPathFromCA`.
    pub fn make_text_path(
        &self,
        name: &str,
        hash: &Hash,
        others: &BTreeSet<StorePath>,
        self_ref: bool,
    ) -> Result<StorePath, MakeStorePathError> {
        if hash.algo() != HashAlgo::Sha256 {
            return Err(MakeStorePathError::BadTextAlgo(hash.algo()));
        }
        if self_ref {
            return Err(MakeStorePathError::TextSelfReference);
        }
        let ty = self.make_type("text".to_owned(), others, false);
        Ok(self.make_store_path(&ty, hash, name)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: &str = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo";

    /// Known answers taken from real store objects registered by C++ Nix
    /// (`ValidPaths.ca` and `Refs` in a local `db.sqlite`, read-only).
    #[test]
    fn content_addressed_paths_match_cpp_nix() {
        use crate::content_address::ContentAddress;
        let dir = StoreDir::default();
        let check = |path: &str, ca: &str, refs: &[&str]| {
            let ca = ContentAddress::parse(ca).unwrap();
            let refs: BTreeSet<StorePath> =
                refs.iter().map(|r| dir.parse_path(r).unwrap()).collect();
            let expected = dir.parse_path(path).unwrap();
            let got = dir
                .make_fixed_output_path(expected.name(), ca.method, &ca.hash, &refs, false)
                .unwrap();
            assert_eq!(got, expected, "{path}");
        };
        // fixed:r:sha256 (source)
        check(
            "/nix/store/l622p70vy8k5sh7y5wizi5f2mic6ynpg-source-stdenv.sh",
            "fixed:r:sha256:1kalkrpili8kz1qr1w7xziaq0vjcwbm4ad8xsb5f43s6palf9mjy",
            &[],
        );
        // fixed:sha256 (flat, output:out)
        check(
            "/nix/store/28gjcxgpb8wznqc5dn45s5xrnbvvf2v7-openssl-3.6.3.tar.gz",
            "fixed:sha256:1wf7lrmxssqcdgcx6m4a07cpvmz515p4bwigdbmkxwpnkij8cfi4",
            &[],
        );
        // text:sha256 with references (a .drv)
        check(
            "/nix/store/zf8dvv680i9z2wpggik614r20n54hyii-hex0-1.9.1.drv",
            "text:sha256:0p9kdyq8j4sjfdrr6rvz92s1ja20956gy98rjqinl0aqff0y5bv7",
            &[
                "/nix/store/2kbbzfsz1hzd21yj0h989s3z40cgrp58-stage0-posix-1.9.1-source.drv",
                "/nix/store/j76if9fyh6aw41qvc8nqr9c8ha4azayn-hex0-seed.drv",
            ],
        );
    }

    #[test]
    fn parse_and_render() {
        let p = StorePath::from_base_name(P).unwrap();
        assert_eq!(p.hash_part(), "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q");
        assert_eq!(p.name(), "foo");
        let dir = StoreDir::default();
        let full = dir.display(&p);
        assert_eq!(full, format!("/nix/store/{P}"));
        assert_eq!(dir.parse_path(&full).unwrap(), p);
        assert_eq!(StorePath::from_parts(&p.hash_bytes(), "foo").unwrap(), p);
    }

    #[test]
    fn rejects() {
        assert!(matches!(
            StorePath::from_base_name("short"),
            Err(StorePathError::TooShort(_))
        ));
        assert!(matches!(
            StorePath::from_base_name("e1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo"),
            Err(StorePathError::BadHashChar(_, 'e'))
        ));
        assert!(matches!(
            StorePath::from_base_name("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q_foo"),
            Err(StorePathError::NoDash(_))
        ));
        for bad in [".", "..", ".-x", "..-x", "a b", "x/y", ""] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
        for ok in [".x", "..x", "foo-1.0", "a+b=c?d_e"] {
            assert!(check_name(ok).is_ok(), "{ok:?}");
        }
        assert!(check_name(&"a".repeat(211)).is_ok());
        assert!(check_name(&"a".repeat(212)).is_err());
        let dir = StoreDir::default();
        assert!(dir.parse_path(&format!("/nix/store/{P}/bin")).is_err());
        assert!(dir.parse_path(&format!("/nix/other/{P}")).is_err());
    }
}
