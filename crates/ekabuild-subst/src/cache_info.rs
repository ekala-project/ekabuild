//! `nix-cache-info`: binary-cache metadata.
//!
//! Mirrors `BinaryCacheStore::init` (`nix:src/libstore/binary-cache-store.cc`):
//! lines are split on `\n` (empty lines skipped), a line without `:` is
//! ignored, the name is everything before the first `:` (not trimmed) and
//! the value is the trimmed rest. `WantMassQuery` is true only for `1`;
//! `Priority` is parsed like `std::stoi`. All fields are also kept verbatim
//! (as DetNix does), so extensions such as `CASLayout` are visible.

use std::collections::BTreeMap;

/// The name of the file at the root of a binary cache.
pub const CACHE_INFO_FILE: &str = "nix-cache-info";

/// Parsed `nix-cache-info`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheInfo {
    /// `StoreDir`, if present.
    pub store_dir: Option<String>,
    /// `WantMassQuery`, if present.
    pub want_mass_query: Option<bool>,
    /// `Priority`, if present (lower is preferred).
    pub priority: Option<i32>,
    /// Every `name: value` pair, last one wins.
    pub fields: BTreeMap<String, String>,
}

/// Error parsing `nix-cache-info`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CacheInfoError {
    /// `std::stoi` throws on a value that does not start with an integer.
    #[error("invalid Priority '{0}' in nix-cache-info")]
    BadPriority(String),
}

/// Upstream `trim` (`nix:src/libutil/strings.cc`): strips " \n\r\t".
fn trim(s: &str) -> &str {
    s.trim_matches([' ', '\n', '\r', '\t'])
}

/// `std::stoi`: leading whitespace, an optional sign, at least one digit;
/// trailing garbage is ignored; out-of-range is an error.
fn stoi(s: &str) -> Option<i32> {
    let s = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let (neg, rest) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let v: i64 = rest[..digits].parse().ok()?;
    i32::try_from(if neg { -v } else { v }).ok()
}

impl CacheInfo {
    /// Parse the contents of `nix-cache-info`.
    pub fn parse(s: &str) -> Result<Self, CacheInfoError> {
        let mut info = Self::default();
        for line in s.split('\n').filter(|l| !l.is_empty()) {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = trim(value);
            match name {
                "StoreDir" => info.store_dir = Some(value.to_owned()),
                "WantMassQuery" => info.want_mass_query = Some(value == "1"),
                "Priority" => {
                    info.priority =
                        Some(stoi(value).ok_or_else(|| CacheInfoError::BadPriority(value.into()))?)
                }
                _ => {}
            }
            info.fields.insert(name.to_owned(), value.to_owned());
        }
        Ok(info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_nixos_org() {
        let i = CacheInfo::parse("StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n").unwrap();
        assert_eq!(i.store_dir.as_deref(), Some("/nix/store"));
        assert_eq!(i.want_mass_query, Some(true));
        assert_eq!(i.priority, Some(40));
        assert_eq!(i.fields.len(), 3);
    }

    #[test]
    fn quirks() {
        let i = CacheInfo::parse(
            "\n\nno colon\nWantMassQuery:true\nPriority:  -7x \nStoreDir:\t/foo \r\nCASLayout: v1",
        )
        .unwrap();
        assert_eq!(i.want_mass_query, Some(false));
        assert_eq!(i.priority, Some(-7));
        assert_eq!(i.store_dir.as_deref(), Some("/foo"));
        assert_eq!(i.fields["CASLayout"], "v1");
        // The name is not trimmed.
        let i = CacheInfo::parse(" Priority: 3\n").unwrap();
        assert_eq!(i.priority, None);
        assert!(CacheInfo::parse("Priority: x\n").is_err());
        assert!(CacheInfo::parse("Priority: 99999999999\n").is_err());
    }
}
