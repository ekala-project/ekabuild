//! [`Node`]: one edge of the Merkle tree.

use crate::digest::{BlobDigest, Digest, DirectoryDigest};
use crate::name::SymlinkTarget;

/// A directory entry without its name. The name is the key in the parent
/// [`Directory`](crate::Directory).
///
/// A NAR's root (or a store path's root) is also a `Node`, so a store path
/// can be a single file or symlink as well as a directory.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Node {
    /// A subdirectory, referenced by digest.
    Directory {
        /// Digest of the child's `directory.v1` encoding.
        digest: DirectoryDigest,
        /// The child's recursive descendant count,
        /// [`Directory::size`](crate::Directory::size). It is part of the
        /// encoding, so the parent digest commits to it.
        size: u64,
    },
    /// A regular file, referenced by blob digest.
    File {
        /// BLAKE3 of the full contents.
        digest: BlobDigest,
        /// Length of the contents in bytes.
        size: u64,
        /// Whether the file is executable. NAR, and so this format, keep
        /// only this one mode bit.
        executable: bool,
    },
    /// A symbolic link. Its target is stored inline.
    Symlink {
        /// The link target.
        target: SymlinkTarget,
    },
}

impl Node {
    /// The digest of the object this node references, or `None` for a
    /// symlink, which references nothing.
    pub fn digest(&self) -> Option<Digest> {
        match self {
            Node::Directory { digest, .. } => Some(digest.digest()),
            Node::File { digest, .. } => Some(digest.digest()),
            Node::Symlink { .. } => None,
        }
    }

    /// How much this node adds to its parent's
    /// [`Directory::size`](crate::Directory::size): 1 for itself, plus a
    /// subdirectory's own size. Returns `None` on `u64` overflow.
    pub fn size_contribution(&self) -> Option<u64> {
        match self {
            Node::Directory { size, .. } => size.checked_add(1),
            Node::File { .. } | Node::Symlink { .. } => Some(1),
        }
    }
}
