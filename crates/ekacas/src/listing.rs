//! Closure listings (`EKC1`, `cas/v1/r/<hashpart>.ekc`): the store-path base
//! names of a pushed root's closure, so a client can fetch every manifest
//! in parallel instead of walking references one level at a time.
//!
//! A listing is an **unsigned hint**: a lying listing only causes extra or
//! missing manifest GETs. The file is one zstd frame whose content is
//!
//! ```text
//! "EKC1\n" ( <base name> "\n" )*
//! ```
//!
//! with base names valid (`<32 nix32 chars>-<name>`), strictly ascending by
//! bytes. The encoding is canonical; decoders reject anything else.

use std::collections::BTreeSet;

use crate::frame::{self, FrameError};
use crate::store_path::{StorePathError, check_base_name};

/// The first line of the listing content, with its newline.
pub const LISTING_MAGIC: &[u8; 5] = b"EKC1\n";
/// Cap on the compressed listing and on its content.
pub const MAX_LISTING_LEN: usize = 16 << 20;

/// Why a listing was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ListingError {
    /// The zstd frame was rejected.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// The content does not start with `EKC1\n`.
    #[error("bad listing magic")]
    BadMagic,
    /// The content does not end with a newline, or is not UTF-8.
    #[error("listing is truncated or not UTF-8")]
    Malformed,
    /// A line is not a store path base name.
    #[error(transparent)]
    StorePath(#[from] StorePathError),
    /// Base names are not strictly ascending.
    #[error("listing entries are not strictly ascending")]
    Unsorted,
    /// The content exceeds [`MAX_LISTING_LEN`].
    #[error("listing exceeds {MAX_LISTING_LEN} bytes")]
    TooLarge,
}

/// A closure listing: a set of store-path base names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    paths: BTreeSet<String>,
}

impl Listing {
    /// A listing of `base_names`, each checked.
    pub fn new<I, S>(base_names: I) -> Result<Self, ListingError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut paths = BTreeSet::new();
        for b in base_names {
            let b = b.into();
            check_base_name(&b)?;
            paths.insert(b);
        }
        Ok(Self { paths })
    }

    /// The base names, sorted.
    pub fn base_names(&self) -> &BTreeSet<String> {
        &self.paths
    }

    /// The canonical content.
    pub fn encode_content(&self) -> Result<Vec<u8>, ListingError> {
        let mut out = LISTING_MAGIC.to_vec();
        for p in &self.paths {
            out.extend_from_slice(p.as_bytes());
            out.push(b'\n');
        }
        if out.len() > MAX_LISTING_LEN {
            return Err(ListingError::TooLarge);
        }
        Ok(out)
    }

    /// The listing file: the content in one zstd frame.
    pub fn encode(&self) -> Result<Vec<u8>, ListingError> {
        let z = frame::compress(&self.encode_content()?)
            .map_err(|e| ListingError::Frame(FrameError::Decompress(e.to_string())))?;
        if z.len() > MAX_LISTING_LEN {
            return Err(ListingError::TooLarge);
        }
        Ok(z)
    }

    /// Decodes a listing file (one zstd frame, both sizes capped at
    /// [`MAX_LISTING_LEN`]).
    pub fn decode(bytes: &[u8]) -> Result<Self, ListingError> {
        let content = frame::decompress_bounded(bytes, MAX_LISTING_LEN, MAX_LISTING_LEN as u64)?;
        Self::decode_content(&content)
    }

    /// Strictly decodes listing content.
    pub fn decode_content(bytes: &[u8]) -> Result<Self, ListingError> {
        if bytes.len() > MAX_LISTING_LEN {
            return Err(ListingError::TooLarge);
        }
        let body = bytes
            .strip_prefix(LISTING_MAGIC)
            .ok_or(ListingError::BadMagic)?;
        let body = std::str::from_utf8(body).map_err(|_| ListingError::Malformed)?;
        let mut paths = BTreeSet::new();
        if body.is_empty() {
            return Ok(Self { paths });
        }
        let body = body.strip_suffix('\n').ok_or(ListingError::Malformed)?;
        let mut prev: Option<&str> = None;
        for line in body.split('\n') {
            check_base_name(line)?;
            if prev.is_some_and(|p| p >= line) {
                return Err(ListingError::Unsorted);
            }
            prev = Some(line);
            paths.insert(line.to_owned());
        }
        Ok(Self { paths })
    }
}
