//! Content addresses.
//!
//! Mirrors upstream `libstore/content-address.cc`. Renderings:
//!
//! - full: `text:sha256:<nix32>`, `fixed:sha256:<nix32>`,
//!   `fixed:r:sha256:<nix32>`, `fixed:git:sha1:<nix32>`
//! - method with algorithm (used on the wire for `AddToStore`):
//!   `text:sha256`, `fixed:r:sha256`, …
//! - method prefix (legacy `addToStore` / `printMethodAlgo`): `text:`, ``,
//!   `r:`, `git:`

use std::fmt;
use std::str::FromStr;

use crate::hash::{Hash, HashAlgo, HashError, HashFormat};

/// How the contents of a store object are hashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ContentAddressMethod {
    /// `builtins.toFile`-style text with references, hashed flat.
    Text,
    /// A single file hashed flat.
    Flat,
    /// A file system object hashed as a NAR.
    NixArchive,
    /// A file system object hashed as git objects.
    Git,
}

/// Error parsing a content address.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContentAddressError {
    #[error("not a content address because it is not in the form '<prefix>:<rest>': {0}")]
    NoPrefix(String),
    #[error("content address hash must be in form '<algo>:<hash>', but found: {0}")]
    NoAlgo(String),
    #[error(
        "content address prefix '{0}' is unrecognized; recognized prefixes are 'text' or 'fixed'"
    )]
    UnknownPrefix(String),
    #[error(transparent)]
    Hash(#[from] HashError),
}

impl ContentAddressMethod {
    /// Modern prefix: `text:`, `fixed:`, `fixed:r:`, `fixed:git:`.
    fn modern_prefix(self) -> &'static str {
        match self {
            Self::Text => "text:",
            Self::Flat => "fixed:",
            Self::NixArchive => "fixed:r:",
            Self::Git => "fixed:git:",
        }
    }

    /// Legacy prefix (`renderPrefix`): `text:`, ``, `r:`, `git:`.
    pub fn legacy_prefix(self) -> &'static str {
        match self {
            Self::Text => "text:",
            Self::Flat => "",
            Self::NixArchive => "r:",
            Self::Git => "git:",
        }
    }

    /// `renderWithAlgo`, e.g. `fixed:r:sha256`.
    pub fn render_with_algo(self, algo: HashAlgo) -> String {
        format!("{}{algo}", self.modern_prefix())
    }

    /// Parse `renderWithAlgo` output.
    pub fn parse_with_algo(s: &str) -> Result<(Self, HashAlgo), ContentAddressError> {
        let with_colon = format!("{s}:");
        let (method, algo, _) = parse_prefix(&with_colon, s)?;
        Ok((method, algo))
    }

    /// Parse the legacy prefix form, consuming it from `s` (`parsePrefix`).
    pub fn parse_legacy_prefix(s: &str) -> (Self, &str) {
        if let Some(r) = s.strip_prefix("r:") {
            (Self::NixArchive, r)
        } else if let Some(r) = s.strip_prefix("git:") {
            (Self::Git, r)
        } else if let Some(r) = s.strip_prefix("text:") {
            (Self::Text, r)
        } else {
            (Self::Flat, s)
        }
    }
}

/// `prefix:...:algo:` → (method, algo, rest after algo's colon).
fn parse_prefix<'a>(
    s: &'a str,
    whole: &str,
) -> Result<(ContentAddressMethod, HashAlgo, &'a str), ContentAddressError> {
    let (prefix, mut rest) = s
        .split_once(':')
        .ok_or_else(|| ContentAddressError::NoPrefix(whole.to_owned()))?;
    let method = match prefix {
        "text" => ContentAddressMethod::Text,
        "fixed" => {
            if let Some(r) = rest.strip_prefix("r:") {
                rest = r;
                ContentAddressMethod::NixArchive
            } else if let Some(r) = rest.strip_prefix("git:") {
                rest = r;
                ContentAddressMethod::Git
            } else {
                ContentAddressMethod::Flat
            }
        }
        other => return Err(ContentAddressError::UnknownPrefix(other.to_owned())),
    };
    let (algo, rest) = rest
        .split_once(':')
        .ok_or_else(|| ContentAddressError::NoAlgo(whole.to_owned()))?;
    Ok((method, algo.parse()?, rest))
}

/// A content address: a method plus the hash computed with it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ContentAddress {
    pub method: ContentAddressMethod,
    pub hash: Hash,
}

impl ContentAddress {
    /// Parse the full form, e.g. `fixed:r:sha256:<hash>`.
    pub fn parse(s: &str) -> Result<Self, ContentAddressError> {
        let (method, algo, rest) = parse_prefix(s, s)?;
        Ok(Self {
            method,
            hash: Hash::parse_non_sri_unprefixed(rest, algo)?,
        })
    }

    /// Parse an optional content address: empty string means none.
    pub fn parse_opt(s: &str) -> Result<Option<Self>, ContentAddressError> {
        if s.is_empty() {
            Ok(None)
        } else {
            Self::parse(s).map(Some)
        }
    }

    /// `printMethodAlgo`, e.g. `r:sha256`.
    pub fn method_algo(&self) -> String {
        format!("{}{}", self.method.legacy_prefix(), self.hash.algo())
    }
}

impl fmt::Display for ContentAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{}",
            self.method.modern_prefix(),
            self.hash.to_string_as(HashFormat::Nix32, true)
        )
    }
}

impl FromStr for ContentAddress {
    type Err = ContentAddressError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Render an optional content address (`""` for none), as upstream
/// `renderContentAddress`.
pub fn render_opt(ca: Option<&ContentAddress>) -> String {
    ca.map(ToString::to_string).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NIX32: &str = "0g7llyj1a4clx503pr982kq2bqb4q8gy98nlwzdg7h497prvgyi9";

    #[test]
    fn round_trips() {
        for (s, method) in [
            (format!("text:sha256:{NIX32}"), ContentAddressMethod::Text),
            (format!("fixed:sha256:{NIX32}"), ContentAddressMethod::Flat),
            (
                format!("fixed:r:sha256:{NIX32}"),
                ContentAddressMethod::NixArchive,
            ),
        ] {
            let ca = ContentAddress::parse(&s).unwrap();
            assert_eq!(ca.method, method);
            assert_eq!(ca.to_string(), s);
        }
        let git = format!("fixed:git:sha1:{}", "1".repeat(32));
        assert_eq!(ContentAddress::parse(&git).unwrap().to_string(), git);
    }

    #[test]
    fn with_algo() {
        assert_eq!(
            ContentAddressMethod::NixArchive.render_with_algo(HashAlgo::Sha256),
            "fixed:r:sha256"
        );
        assert_eq!(
            ContentAddressMethod::parse_with_algo("text:sha256").unwrap(),
            (ContentAddressMethod::Text, HashAlgo::Sha256)
        );
        assert_eq!(
            ContentAddressMethod::parse_with_algo("fixed:git:sha1").unwrap(),
            (ContentAddressMethod::Git, HashAlgo::Sha1)
        );
    }

    #[test]
    fn errors() {
        assert!(matches!(
            ContentAddress::parse("nope"),
            Err(ContentAddressError::NoPrefix(_))
        ));
        assert!(matches!(
            ContentAddress::parse("weird:sha256:x"),
            Err(ContentAddressError::UnknownPrefix(_))
        ));
        assert!(matches!(
            ContentAddress::parse("fixed:r:sha256"),
            Err(ContentAddressError::NoAlgo(_))
        ));
        assert_eq!(ContentAddress::parse_opt("").unwrap(), None);
    }
}
