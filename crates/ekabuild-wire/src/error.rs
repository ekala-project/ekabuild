//! Errors produced while encoding or decoding wire data.

use ekabuild_core::content_address::ContentAddressError;
use ekabuild_core::derived_path::{DerivedPathError, NoLegacyFormError};
use ekabuild_core::hash::HashError;
use ekabuild_core::signature::SignatureError;
use ekabuild_core::store_path::StorePathError;

/// Error encoding or decoding protocol data.
///
/// Decoders never panic on bad input; every malformed or truncated input
/// maps to one of these.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    /// The input ended before a complete value was read (upstream
    /// `EndOfFile`).
    #[error("unexpected end of input")]
    Truncated,
    /// An I/O error other than end of input.
    #[error("I/O error: {0}")]
    Io(std::io::Error),
    /// A number exceeded the range of the type it is read into (upstream
    /// `readNum`'s `SerialisationError`).
    #[error("serialised integer {value} is too large for type '{ty}'")]
    IntegerTooLarge { value: u64, ty: &'static str },
    /// String padding bytes were not all zero.
    #[error("non-zero padding")]
    NonZeroPadding,
    /// A length prefix exceeded the configured limit.
    #[error("string of length {len} exceeds the limit of {max} bytes")]
    StringTooLong { len: u64, max: u64 },
    /// A value read from the wire exceeded the configured size limit.
    #[error("value of at least {len} bytes exceeds the limit of {max} bytes")]
    ValueTooLarge { len: u64, max: u64 },
    /// A string was not UTF-8 where text was expected.
    #[error("string is not valid UTF-8")]
    InvalidUtf8,
    /// A tag or enum discriminant had an unknown value.
    #[error("invalid {what} {value} from remote")]
    InvalidTag { what: &'static str, value: u64 },
    /// Trailing bytes after a value that should have consumed all input.
    #[error("{0} trailing bytes after value")]
    TrailingBytes(usize),
    /// A magic number did not match.
    #[error("protocol mismatch: expected magic {expected:#x}, got {got:#x}")]
    BadMagic { expected: u64, got: u64 },
    /// A peer's protocol version is not supported.
    #[error("unsupported protocol version {major}.{minor}: {reason}")]
    UnsupportedVersion {
        major: u8,
        minor: u8,
        reason: &'static str,
    },
    /// The value can't be encoded or decoded with the negotiated protocol
    /// (version too old, feature not negotiated, or wrong protocol).
    #[error("{0}")]
    NotSupported(String),
    /// A value is not well-formed for its type.
    #[error("invalid {what}: {msg}")]
    Invalid { what: &'static str, msg: String },
    #[error(transparent)]
    StorePath(#[from] StorePathError),
    #[error(transparent)]
    ContentAddress(#[from] ContentAddressError),
    #[error(transparent)]
    Hash(#[from] HashError),
    #[error(transparent)]
    Signature(#[from] SignatureError),
    #[error(transparent)]
    DerivedPath(#[from] DerivedPathError),
    #[error(transparent)]
    NoLegacyForm(#[from] NoLegacyFormError),
}

impl From<std::io::Error> for WireError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Self::Truncated
        } else {
            Self::Io(e)
        }
    }
}

impl WireError {
    pub(crate) fn invalid(what: &'static str, msg: impl Into<String>) -> Self {
        Self::Invalid {
            what,
            msg: msg.into(),
        }
    }
}

/// Result alias for wire operations.
pub type Result<T, E = WireError> = std::result::Result<T, E>;
