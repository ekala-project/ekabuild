//! Content-addressed object model shared by ekabuild, ekapkgs-serve and peers.
//!
//! # Object model
//!
//! A store path's contents form a Merkle tree of three node kinds
//! ([`Node`]):
//!
//! - **File blobs**, addressed by [`BlobDigest`] = BLAKE3 of the full file
//!   contents. Blobs above [`chunking::CHUNK_THRESHOLD`] are stored as
//!   FastCDC chunks ([`ChunkDigest`] = BLAKE3 of the chunk). The blob digest
//!   is always computed over the whole contents, so it does not depend on
//!   chunking.
//! - **Directories** ([`Directory`]), addressed by [`DirectoryDigest`] =
//!   BLAKE3 of the canonical `directory.v1` encoding: entries sorted by raw
//!   name bytes, each a file (digest, size, executable bit), a subdirectory
//!   (digest, recursive descendant count) or a symlink (inline target).
//! - **Symlinks**, which have no object of their own. The target is stored
//!   inline in the parent directory.
//!
//! Blobs above the threshold are described by a [`BlobIndex`] (`blob.v1`,
//! see [`blob`]), stored under the blob digest and verified by re-hashing
//! the concatenated chunks.
//!
//! This maps one-to-one onto NAR. Names and targets are raw bytes
//! ([`Name`], [`SymlinkTarget`]) with Nix's NAR limits, and only the
//! executable bit is kept.
//!
//! # Compatibility and stability
//!
//! The hashes are plain BLAKE3 and the directory encoding is byte-identical to
//! casita's `casita.directory.v1` (Decision 19). So blob and directory digests
//! match casita, snix and ekapkgs blob digests, and directories match casita.
//!
//! **These formats are frozen.** The directory encoding, the `blob.v1`
//! chunk-list encoding, the digest
//! definitions and the chunking parameters (min/avg/max 4/16/64 KiB, FastCDC
//! v2020 from `fastcdc =3.2.1`) define stored data. Changing any of them
//! invalidates existing digests or breaks dedup continuity. Golden tests pin
//! the exact bytes, digests and cut points. A change needs a new format
//! version, not an updated golden value.
//!
//! # Cache formats (ekacas cache v1)
//!
//! The substitution formats (`docs/m4-design.md` §2) live here too, so that
//! ekabuild and ekapkgs-serve share one implementation:
//!
//! - [`pack`]: `EKBPACK1` packs of `EKOB` records, the local and wire pack
//!   format;
//! - [`manifest`]: `ekm.v1` path manifests;
//! - [`fingerprint`]: `CASRoot` text, the `ekacas-1;` fingerprint and
//!   `CASSig`, with the Ed25519 keys of [`keys`];
//! - [`listing`]: `EKC1` closure listings;
//! - [`layout`]: the static HTTP layout;
//! - [`delta`]: `delta.v1` byte-level deltas between blobs (M4b).
//!
//! Every encoding is versioned and canonical: decoders reject any input that
//! the encoder would not produce byte for byte (zstd-compressed bytes
//! excepted: canonicality is over the decompressed content). The byte-level
//! definitions are in `FORMATS.md`, pinned by golden vectors in
//! `tests/golden_cache.rs`.
//!
//! This crate depends on no other ekabuild crate.

pub mod blob;
pub mod chunking;
pub mod delta;
pub mod delta_base;
pub mod digest;
pub mod directory;
pub mod fingerprint;
mod frame;
pub mod keys;
pub mod layout;
pub mod listing;
pub mod manifest;
pub mod manifest_v2;
pub mod name;
pub mod node;
pub mod pack;
pub mod store_path;

pub use blob::{BlobChunk, BlobIndex, BlobIndexError, BlobVerifier, BlobVerifyError};
pub use delta::{Delta, DeltaError};
pub use digest::{
    BlobDigest, ChunkDigest, DIGEST_LEN, Digest, DigestError, DirectoryDigest, SAMPLE_DIVISOR,
};
pub use directory::{DecodeError, Directory, DirectoryError};
pub use frame::FrameError;
pub use keys::{KeyError, PublicKey, SecretKey, Signature};
pub use listing::{Listing, ListingError};
pub use manifest::{Layout, Location, ManifestError, PathManifest, Statement, Tree};
pub use manifest_v2::{BaseContent, ManifestV2};
pub use name::{MAX_NAME_LEN, MAX_TARGET_LEN, Name, NameError, SymlinkTarget, SymlinkTargetError};
pub use node::Node;
pub use pack::{Codec, ObjectKind, RecordError};
