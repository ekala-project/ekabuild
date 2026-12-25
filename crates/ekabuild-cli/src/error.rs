//! One error type for the CLI: a message, built from any lower-level error.

use std::fmt;

/// An error with a message for the user.
#[derive(Debug)]
pub(crate) struct Error(String);

pub(crate) type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub(crate) fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

macro_rules! from_display {
    ($($t:ty),* $(,)?) => {$(
        impl From<$t> for Error {
            fn from(e: $t) -> Self {
                Self(e.to_string())
            }
        }
    )*};
}

from_display!(
    std::io::Error,
    ekabuild_wire::WireError,
    ekabuild_store::StoreError,
    ekabuild_store::objects::ObjectError,
    ekabuild_nar::NarError,
    ekabuild_core::store_path::StorePathError,
    ekacas::ManifestError,
    ekacas::store_path::StorePathError,
    ekacas::ListingError,
    ekacas::KeyError,
    ekacas::DirectoryError,
    ekacas::NameError,
    ekacas::SymlinkTargetError,
    rusqlite::Error,
    reqwest::Error,
);
