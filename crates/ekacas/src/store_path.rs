//! Store-path syntax checks and Nix base-32, as far as ekacas formats need
//! them. `ekacas` does not depend on `ekabuild-core`, so this is a small,
//! self-contained copy of upstream's rules:
//!
//! - `nix:src/libstore/path.cc` (`checkName`, the hash-part check);
//! - `nix:src/libutil/hash.cc` / `base-nix-32.cc` (Nix base-32 encoding).

/// Nix base-32 alphabet (no `e`, `o`, `u`, `t`).
pub const NIX32_ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";
/// Length of a store path hash part.
pub const HASH_PART_LEN: usize = 32;
/// Upper bound on a store path name (`StorePath::MaxNameLen`).
pub const MAX_NAME_LEN: usize = 211;
/// Upper bound on a whole store path string in ekacas formats.
pub const MAX_STORE_PATH_LEN: usize = 4096;

/// Why a string is not a store path.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StorePathError {
    /// Not an absolute path with a non-root store directory, or too long.
    #[error("'{0}' is not an absolute path in a store directory")]
    NotInStoreDir(String),
    /// The hash part is not 32 Nix base-32 characters followed by `-`.
    #[error("'{0}' has an invalid hash part")]
    BadHashPart(String),
    /// The name violates `checkName`.
    #[error("'{0}' has an invalid name")]
    BadName(String),
}

/// Nix base-32 encoding of `bytes` (`printHash32`).
pub fn nix32_encode(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let len = (bytes.len() * 8 - 1) / 5 + 1;
    let mut s = String::with_capacity(len);
    for n in (0..len).rev() {
        let b = n * 5;
        let i = b / 8;
        let j = b % 8;
        let lo = u32::from(bytes[i]) >> j;
        let hi = bytes.get(i + 1).map_or(0, |&x| u32::from(x) << (8 - j));
        s.push(char::from(NIX32_ALPHABET[((lo | hi) & 0x1f) as usize]));
    }
    s
}

/// Whether `s` is a valid hash part: 32 Nix base-32 characters.
pub fn is_hash_part(s: &str) -> bool {
    s.len() == HASH_PART_LEN && s.bytes().all(|c| NIX32_ALPHABET.contains(&c))
}

/// `checkName` (`nix:src/libstore/path.cc`).
pub fn is_valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > MAX_NAME_LEN {
        return false;
    }
    if b[0] == b'.' {
        match b.get(1) {
            None | Some(b'-') => return false,
            Some(b'.') if matches!(b.get(2), None | Some(b'-')) => return false,
            _ => {}
        }
    }
    b.iter()
        .all(|&c| c.is_ascii_alphanumeric() || b"+-._?=".contains(&c))
}

/// Checks a store path base name (`<hash>-<name>`) and returns its hash part.
pub fn check_base_name(base: &str) -> Result<&str, StorePathError> {
    let (hash, name) = base
        .split_at_checked(HASH_PART_LEN)
        .ok_or_else(|| StorePathError::BadHashPart(base.to_owned()))?;
    if !is_hash_part(hash) {
        return Err(StorePathError::BadHashPart(base.to_owned()));
    }
    let name = name
        .strip_prefix('-')
        .ok_or_else(|| StorePathError::BadHashPart(base.to_owned()))?;
    if !is_valid_name(name) {
        return Err(StorePathError::BadName(base.to_owned()));
    }
    Ok(hash)
}

/// Splits a full store path into its store directory and base name,
/// checking the syntax: an absolute store directory other than `/`, no
/// empty or `.`/`..` components or trailing `/`, and a valid base name.
pub fn split_store_path(path: &str) -> Result<(&str, &str), StorePathError> {
    let bad = || StorePathError::NotInStoreDir(path.to_owned());
    if path.len() > MAX_STORE_PATH_LEN || !path.starts_with('/') {
        return Err(bad());
    }
    let (dir, base) = path.rsplit_once('/').ok_or_else(bad)?;
    if dir.is_empty()
        || dir[1..]
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == ".." || c.contains('\0'))
    {
        return Err(bad());
    }
    check_base_name(base)?;
    Ok((dir, base))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nix32_known_answers() {
        // sha256("") as printed by `nix hash file --base32 /dev/null`.
        let empty = data_encoding::HEXLOWER
            .decode(b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
            .unwrap();
        assert_eq!(
            nix32_encode(&empty),
            "0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73"
        );
        assert_eq!(nix32_encode(&[0xff]), "7z");
        assert_eq!(nix32_encode(&[]), "");
    }

    #[test]
    fn store_paths() {
        let ok = "/nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-foo-1.0";
        assert_eq!(
            split_store_path(ok).unwrap(),
            ("/nix/store", "n5wkd9frr45pa74if5gpz9j7mifg27fh-foo-1.0")
        );
        assert!(split_store_path("/a/b/n5wkd9frr45pa74if5gpz9j7mifg27fh-x").is_ok());
        for bad in [
            "",
            "nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-foo",
            "/n5wkd9frr45pa74if5gpz9j7mifg27fh-foo",
            "/nix//n5wkd9frr45pa74if5gpz9j7mifg27fh-foo",
            "/nix/../n5wkd9frr45pa74if5gpz9j7mifg27fh-foo",
            "/nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-foo/",
            "/nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fe-foo",
            "/nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh_foo",
            "/nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-",
            "/nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-.",
            "/nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-..-x",
            "/nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-a b",
            "/nix/store/n5wkd9frr45pa74if5gpz9j7mifg27f",
        ] {
            assert!(split_store_path(bad).is_err(), "{bad:?}");
        }
        assert!(is_valid_name(".a"));
        assert!(is_valid_name("..a"));
        assert!(is_valid_name(&"x".repeat(211)));
        assert!(!is_valid_name(&"x".repeat(212)));
    }
}
