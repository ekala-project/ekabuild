//! Validated directory entry names and symlink targets.
//!
//! Both are **raw bytes**, not UTF-8: Nix store paths may contain any byte
//! except the ones excluded below, and a NAR that Nix accepts must always be
//! representable.
//!
//! # Relation to Nix NAR limits
//!
//! The rules match what `nix:src/libutil/archive.cc` (`parse`, Nix 2.37)
//! accepts when it reads a NAR:
//!
//! | Rule | Nix | ekacas |
//! |---|---|---|
//! | entry name length | `narMaxName = 255` (`readString` limit) | [`MAX_NAME_LEN`] = 255 |
//! | entry name content | `FilenameView::fromStringThrowing` rejects empty, `.`, `..`, `/`, NUL (`nix:src/libutil/include/nix/util/filename.hh`, `BadFilename::whyInvalid`) | same |
//! | entry order | `name <= prevName` is rejected, so strictly ascending `std::string` order, which compares as `unsigned char` | strictly ascending raw-byte order (`Ord for [u8]`) |
//! | symlink target | `narMaxTarget = 4095`, non-empty, no NUL | [`MAX_TARGET_LEN`] = 4095, non-empty, no NUL |
//!
//! Differences:
//!
//! - Nix limits directory nesting to `narMaxDepth = 64`
//!   (`nix:src/libutil/include/nix/util/archive.hh`). A `directory.v1` object
//!   only knows its direct children, so depth is not a property of this format.
//!   Callers that convert to and from NAR enforce it.
//! - With `use-case-hack` (macOS), Nix rewrites colliding names by appending
//!   `~nix~case~hack~N`, which can push a name past 255 bytes on disk. ekacas
//!   stores the NAR names, which carry no suffix. The case hack belongs to the
//!   materialisation layer.
//! - The rules are the same as casita's `PathComponent` and `SymlinkTarget`
//!   (`casita:crates/casita/src/path.rs`).

use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

/// Maximum length of a [`Name`] in bytes (Nix `narMaxName`).
pub const MAX_NAME_LEN: usize = 255;

/// Maximum length of a [`SymlinkTarget`] in bytes (Nix `narMaxTarget`).
pub const MAX_TARGET_LEN: usize = 4095;

/// Why a byte string is not a valid [`Name`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NameError {
    /// The name is empty.
    #[error("name is empty")]
    Empty,
    /// The name is longer than [`MAX_NAME_LEN`] bytes.
    #[error("name is {0} bytes, longer than {MAX_NAME_LEN}")]
    TooLong(usize),
    /// The name is `.`.
    #[error("name is `.`")]
    Dot,
    /// The name is `..`.
    #[error("name is `..`")]
    DotDot,
    /// The name contains `/`.
    #[error("name contains `/`")]
    Slash,
    /// The name contains a NUL byte.
    #[error("name contains a NUL byte")]
    Nul,
}

/// Why a byte string is not a valid [`SymlinkTarget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SymlinkTargetError {
    /// The target is empty.
    #[error("symlink target is empty")]
    Empty,
    /// The target is longer than [`MAX_TARGET_LEN`] bytes.
    #[error("symlink target is {0} bytes, longer than {MAX_TARGET_LEN}")]
    TooLong(usize),
    /// The target contains a NUL byte.
    #[error("symlink target contains a NUL byte")]
    Nul,
}

/// One path component: the name of a directory entry.
///
/// Guaranteed to be 1..=255 bytes, without `/` or NUL, and not `.` or `..`.
/// Any other bytes are allowed, including invalid UTF-8.
///
/// `Ord` is lexicographic over the raw bytes, the canonical entry order of
/// both NAR and `directory.v1`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(Box<[u8]>);

impl Name {
    /// Checks whether `bytes` is a valid name, without allocating.
    pub fn validate(bytes: &[u8]) -> Result<(), NameError> {
        match bytes {
            [] => Err(NameError::Empty),
            b"." => Err(NameError::Dot),
            b".." => Err(NameError::DotDot),
            _ if bytes.len() > MAX_NAME_LEN => Err(NameError::TooLong(bytes.len())),
            _ if bytes.contains(&b'/') => Err(NameError::Slash),
            _ if bytes.contains(&0) => Err(NameError::Nul),
            _ => Ok(()),
        }
    }

    /// Validates and wraps `bytes`.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, NameError> {
        let bytes = bytes.into();
        Self::validate(&bytes)?;
        Ok(Self(bytes.into_boxed_slice()))
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Conversion and formatting impls shared by [`Name`] and [`SymlinkTarget`].
/// The type must provide `new(impl Into<Vec<u8>>) -> Result<Self, $err>`.
macro_rules! byte_newtype_impls {
    ($ty:ident, $err:ty) => {
        impl TryFrom<&[u8]> for $ty {
            type Error = $err;

            fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
                Self::new(bytes)
            }
        }

        impl TryFrom<Vec<u8>> for $ty {
            type Error = $err;

            fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
                Self::new(bytes)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = $err;

            fn try_from(s: &str) -> Result<Self, Self::Error> {
                Self::new(s.as_bytes())
            }
        }

        impl FromStr for $ty {
            type Err = $err;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s.as_bytes())
            }
        }

        impl AsRef<[u8]> for $ty {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl From<$ty> for Vec<u8> {
            fn from(v: $ty) -> Vec<u8> {
                v.0.into_vec()
            }
        }

        /// Shows the bytes with non-printable-ASCII escaped (`\xff`).
        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0.escape_ascii(), f)
            }
        }

        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}(\"{}\")", stringify!($ty), self.0.escape_ascii())
            }
        }
    };
}

byte_newtype_impls!(Name, NameError);

/// Lets a `BTreeMap<Name, _>` be probed with any `&[u8]`. Sound because
/// `Ord`, `Eq` and `Hash` for `Name` are those of its bytes.
impl Borrow<[u8]> for Name {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

/// The target of a symbolic link, stored inline in its directory.
///
/// Guaranteed to be 1..=4095 bytes without NUL. Unlike [`Name`], it may
/// contain `/`, `.` and `..`, and need not be UTF-8.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SymlinkTarget(Box<[u8]>);

impl SymlinkTarget {
    /// Checks whether `bytes` is a valid symlink target, without allocating.
    pub fn validate(bytes: &[u8]) -> Result<(), SymlinkTargetError> {
        if bytes.is_empty() {
            Err(SymlinkTargetError::Empty)
        } else if bytes.len() > MAX_TARGET_LEN {
            Err(SymlinkTargetError::TooLong(bytes.len()))
        } else if bytes.contains(&0) {
            Err(SymlinkTargetError::Nul)
        } else {
            Ok(())
        }
    }

    /// Validates and wraps `bytes`.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, SymlinkTargetError> {
        let bytes = bytes.into();
        Self::validate(&bytes)?;
        Ok(Self(bytes.into_boxed_slice()))
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

byte_newtype_impls!(SymlinkTarget, SymlinkTargetError);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_names() {
        for n in [
            &b"a"[..],
            b".hidden",
            b"...",
            b"with space",
            b"\xff\xfe",
            b"\\",
            &[b'x'; MAX_NAME_LEN],
        ] {
            assert_eq!(Name::new(n).unwrap().as_bytes(), n);
        }
    }

    #[test]
    fn invalid_names() {
        assert_eq!(Name::new(b""), Err(NameError::Empty));
        assert_eq!(Name::new(b"."), Err(NameError::Dot));
        assert_eq!(Name::new(b".."), Err(NameError::DotDot));
        assert_eq!(Name::new(b"a/b"), Err(NameError::Slash));
        assert_eq!(Name::new(b"/"), Err(NameError::Slash));
        assert_eq!(Name::new(b"a\0"), Err(NameError::Nul));
        assert_eq!(
            Name::new(vec![b'x'; MAX_NAME_LEN + 1]),
            Err(NameError::TooLong(256))
        );
    }

    #[test]
    fn order_is_raw_bytes() {
        let n = |s: &[u8]| Name::new(s).unwrap();
        assert!(n(b"a") < n(b"aa"));
        assert!(n(b"aa") < n(b"b"));
        assert!(n(b"B") < n(b"a"), "case-sensitive, ASCII order");
        assert!(n(b"z") < n(b"\x80"), "high bytes sort as unsigned");
    }

    #[test]
    fn targets() {
        for t in [&b"../a/b"[..], b".", b"..", b"/abs", b"\xff"] {
            assert!(SymlinkTarget::new(t).is_ok());
        }
        assert!(SymlinkTarget::new(vec![b'x'; MAX_TARGET_LEN]).is_ok());
        assert_eq!(SymlinkTarget::new(b""), Err(SymlinkTargetError::Empty));
        assert_eq!(SymlinkTarget::new(b"a\0b"), Err(SymlinkTargetError::Nul));
        assert_eq!(
            SymlinkTarget::new(vec![b'x'; MAX_TARGET_LEN + 1]),
            Err(SymlinkTargetError::TooLong(4096))
        );
    }

    #[test]
    fn display_escapes() {
        let n = Name::new(b"a\xffb").unwrap();
        assert_eq!(n.to_string(), "a\\xffb");
        assert_eq!(format!("{n:?}"), "Name(\"a\\xffb\")");
    }
}
