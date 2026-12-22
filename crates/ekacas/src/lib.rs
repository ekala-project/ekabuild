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

pub mod blob;
pub mod chunking;
pub mod digest;
pub mod directory;
pub mod name;
pub mod node;

pub use blob::{BlobChunk, BlobIndex, BlobIndexError, BlobVerifier, BlobVerifyError};
pub use digest::{BlobDigest, ChunkDigest, DIGEST_LEN, Digest, DigestError, DirectoryDigest};
pub use directory::{DecodeError, Directory, DirectoryError};
pub use name::{MAX_NAME_LEN, MAX_TARGET_LEN, Name, NameError, SymlinkTarget, SymlinkTargetError};
pub use node::Node;
