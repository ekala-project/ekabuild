//! [`Directory`] and its frozen `directory.v1` encoding.
//!
//! # Encoding
//!
//! Byte-identical to casita's `casita.directory.v1`
//! (`casita:crates/casita/src/encode.rs`):
//!
//! ```text
//! u64le entry_count
//! per entry, strictly ascending by raw name bytes:
//!   u8 tag (0 = directory, 1 = file, 2 = symlink)
//!   u64le name_len; name
//!   directory: 32-byte digest; u64le size
//!   file:      32-byte digest; u64le size; u8 executable (0 | 1)
//!   symlink:   u64le target_len; target
//! ```
//!
//! A directory's digest is plain `BLAKE3(encoding)`. The encoding has no
//! domain separation; the object kind comes from context (the referencing
//! node's tag), as in casita.
//!
//! [`Directory::decode`] accepts exactly the outputs of
//! [`Directory::encode`] of at most [`MAX_DIRECTORY_LEN`] bytes, so each
//! directory digest has a single valid preimage.

use std::collections::BTreeMap;
use std::collections::btree_map::{self, Entry};

use crate::digest::{BlobDigest, DIGEST_LEN, Digest, DirectoryDigest};
use crate::name::{Name, NameError, SymlinkTarget, SymlinkTargetError};
use crate::node::Node;

/// Tag byte for [`Node::Directory`].
pub const TAG_DIRECTORY: u8 = 0;
/// Tag byte for [`Node::File`].
pub const TAG_FILE: u8 = 1;
/// Tag byte for [`Node::Symlink`].
pub const TAG_SYMLINK: u8 = 2;

/// Largest `directory.v1` encoding (64 MiB), the cap on a directory
/// record's `raw_len` (`FORMATS.md` §1.1, concern 281). The format bounds
/// an entry (at most 305 bytes for a file or directory with a 255-byte
/// name, 4367 for a symlink with a 4095-byte target) but not their number,
/// so this is a fixed bound: at least 220,000 entries even with maximal
/// names, about 800,000 at 30-byte names, and 15,000 if every entry is a
/// maximal symlink. It is 1/8 of a manifest's content cap
/// ([`crate::manifest::MAX_CONTENT_LEN`]), which holds a path's
/// directories.
pub const MAX_DIRECTORY_LEN: usize = 64 << 20;

/// Errors from building a [`Directory`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DirectoryError {
    /// An entry with this name already exists.
    #[error("duplicate entry name `{0}`")]
    DuplicateName(Name),
    /// The recursive descendant count would overflow `u64`.
    #[error("recursive directory size overflows u64")]
    SizeOverflow,
}

/// Errors from [`Directory::decode`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The input ended inside a field.
    #[error("unexpected end of directory encoding")]
    UnexpectedEof,
    /// Bytes remain after the last declared entry.
    #[error("{0} trailing bytes after directory encoding")]
    TrailingBytes(usize),
    /// An entry tag was not 0, 1 or 2.
    #[error("unknown entry tag {0}")]
    UnknownTag(u8),
    /// A length prefix does not fit in `usize`.
    #[error("length prefix {0} does not fit in memory")]
    LengthOverflow(u64),
    /// An entry name is invalid.
    #[error("invalid entry name: {0}")]
    Name(#[from] NameError),
    /// A symlink target is invalid.
    #[error("invalid symlink target: {0}")]
    SymlinkTarget(#[from] SymlinkTargetError),
    /// An entry name sorts before the previous one.
    #[error("entry `{0}` is out of order")]
    Unsorted(Name),
    /// An entry name equals the previous one.
    #[error("duplicate entry name `{0}`")]
    DuplicateName(Name),
    /// A file's executable byte was not 0 or 1.
    #[error("invalid executable flag {0}, expected 0 or 1")]
    InvalidExecutable(u8),
    /// The recursive descendant count overflows `u64`.
    #[error("recursive directory size overflows u64")]
    SizeOverflow,
    /// The encoding is longer than [`MAX_DIRECTORY_LEN`].
    #[error("directory encoding of {0} bytes exceeds {MAX_DIRECTORY_LEN}")]
    TooLarge(usize),
}

/// A directory: a map from [`Name`] to [`Node`], kept in canonical order.
///
/// The recursive descendant count ([`Directory::size`]) is kept up to date on
/// every insertion, with overflow checks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Directory {
    entries: BTreeMap<Name, Node>,
    size: u64,
}

impl Directory {
    /// An empty directory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a directory from entries in any order. Fails on duplicates or
    /// size overflow.
    pub fn try_from_entries<I>(entries: I) -> Result<Self, DirectoryError>
    where
        I: IntoIterator<Item = (Name, Node)>,
    {
        let mut dir = Self::new();
        for (name, node) in entries {
            dir.insert(name, node)?;
        }
        Ok(dir)
    }

    /// Adds an entry. Fails, leaving `self` unchanged, if `name` exists or the
    /// size would overflow.
    pub fn insert(&mut self, name: Name, node: Node) -> Result<(), DirectoryError> {
        let size = node
            .size_contribution()
            .and_then(|c| self.size.checked_add(c))
            .ok_or(DirectoryError::SizeOverflow)?;
        match self.entries.entry(name) {
            Entry::Occupied(e) => Err(DirectoryError::DuplicateName(e.key().clone())),
            Entry::Vacant(e) => {
                e.insert(node);
                self.size = size;
                Ok(())
            }
        }
    }

    /// Looks up an entry by raw name bytes.
    pub fn get(&self, name: &[u8]) -> Option<&Node> {
        self.entries.get(name)
    }

    /// Number of direct entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Recursive descendant count: `len()` plus the `size` of every child
    /// directory. This is the value a parent stores in [`Node::Directory`].
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Entries in canonical (raw-byte name) order.
    pub fn iter(&self) -> btree_map::Iter<'_, Name, Node> {
        self.entries.iter()
    }

    /// A [`Node::Directory`] pointing at this directory.
    pub fn as_node(&self) -> Node {
        Node::Directory {
            digest: self.digest(),
            size: self.size,
        }
    }

    /// The canonical `directory.v1` encoding (see the [module docs](self)).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        put_u64(&mut out, self.entries.len() as u64);
        for (name, node) in &self.entries {
            match node {
                Node::Directory { digest, size } => {
                    out.push(TAG_DIRECTORY);
                    put_bytes(&mut out, name.as_bytes());
                    out.extend_from_slice(digest.as_bytes());
                    put_u64(&mut out, *size);
                }
                Node::File {
                    digest,
                    size,
                    executable,
                } => {
                    out.push(TAG_FILE);
                    put_bytes(&mut out, name.as_bytes());
                    out.extend_from_slice(digest.as_bytes());
                    put_u64(&mut out, *size);
                    out.push(u8::from(*executable));
                }
                Node::Symlink { target } => {
                    out.push(TAG_SYMLINK);
                    put_bytes(&mut out, name.as_bytes());
                    put_bytes(&mut out, target.as_bytes());
                }
            }
        }
        out
    }

    /// Exact length of [`encode`](Self::encode)'s output.
    pub fn encoded_len(&self) -> usize {
        8 + self
            .entries
            .iter()
            .map(|(name, node)| {
                1 + 8
                    + name.as_bytes().len()
                    + match node {
                        Node::Directory { .. } => DIGEST_LEN + 8,
                        Node::File { .. } => DIGEST_LEN + 8 + 1,
                        Node::Symlink { target } => 8 + target.as_bytes().len(),
                    }
            })
            .sum::<usize>()
    }

    /// `BLAKE3(self.encode())`.
    pub fn digest(&self) -> DirectoryDigest {
        DirectoryDigest::new(Digest::of(&self.encode()))
    }

    /// Strictly decodes a `directory.v1` encoding.
    ///
    /// Accepts only canonical encodings: names must be valid and strictly
    /// ascending, tags known, executable bytes 0 or 1, and no bytes may
    /// follow the last entry. The declared entry count never drives an
    /// allocation. The caller must still check the digest of `bytes` against
    /// the address they were fetched under.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_DIRECTORY_LEN {
            return Err(DecodeError::TooLarge(bytes.len()));
        }
        let mut r = Reader(bytes);
        let count = r.u64()?;
        let mut dir = Self::new();
        let mut prev: Option<Name> = None;
        for _ in 0..count {
            let tag = r.u8()?;
            if tag > TAG_SYMLINK {
                return Err(DecodeError::UnknownTag(tag));
            }
            let name = Name::new(r.len_prefixed()?)?;
            if let Some(prev) = &prev {
                if name == *prev {
                    return Err(DecodeError::DuplicateName(name));
                }
                if name < *prev {
                    return Err(DecodeError::Unsorted(name));
                }
            }
            let node = match tag {
                TAG_DIRECTORY => Node::Directory {
                    digest: DirectoryDigest::new(r.digest()?),
                    size: r.u64()?,
                },
                TAG_FILE => Node::File {
                    digest: BlobDigest::new(r.digest()?),
                    size: r.u64()?,
                    executable: match r.u8()? {
                        0 => false,
                        1 => true,
                        b => return Err(DecodeError::InvalidExecutable(b)),
                    },
                },
                _ => Node::Symlink {
                    target: SymlinkTarget::new(r.len_prefixed()?)?,
                },
            };
            prev = Some(name.clone());
            dir.insert(name, node).map_err(|e| match e {
                DirectoryError::DuplicateName(n) => DecodeError::DuplicateName(n),
                DirectoryError::SizeOverflow => DecodeError::SizeOverflow,
            })?;
        }
        if !r.0.is_empty() {
            return Err(DecodeError::TrailingBytes(r.0.len()));
        }
        Ok(dir)
    }
}

impl<'a> IntoIterator for &'a Directory {
    type Item = (&'a Name, &'a Node);
    type IntoIter = btree_map::Iter<'a, Name, Node>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

impl IntoIterator for Directory {
    type Item = (Name, Node);
    type IntoIter = btree_map::IntoIter<Name, Node>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u64(out, b.len() as u64);
    out.extend_from_slice(b);
}

/// A cursor over the remaining input.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.0.len() < n {
            return Err(DecodeError::UnexpectedEof);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        let b = self.take(1)?;
        Ok(b[0])
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(buf))
    }

    fn digest(&mut self) -> Result<Digest, DecodeError> {
        let mut buf = [0u8; DIGEST_LEN];
        buf.copy_from_slice(self.take(DIGEST_LEN)?);
        Ok(Digest::from_bytes(buf))
    }

    fn len_prefixed(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = self.u64()?;
        let len = usize::try_from(len).map_err(|_| DecodeError::LengthOverflow(len))?;
        self.take(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(b: &[u8]) -> Name {
        Name::new(b).unwrap()
    }

    fn link(t: &[u8]) -> Node {
        Node::Symlink {
            target: SymlinkTarget::new(t).unwrap(),
        }
    }

    fn file(byte: u8) -> Node {
        Node::File {
            digest: BlobDigest::from_bytes([byte; 32]),
            size: 1,
            executable: false,
        }
    }

    /// Hand-assembled entry with a symlink body.
    fn raw_symlink_dir(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut b = Vec::new();
        put_u64(&mut b, entries.len() as u64);
        for (n, t) in entries {
            b.push(TAG_SYMLINK);
            put_bytes(&mut b, n);
            put_bytes(&mut b, t);
        }
        b
    }

    #[test]
    fn insertion_order_does_not_matter() {
        let a =
            Directory::try_from_entries([(name(b"a"), link(b"x")), (name(b"b"), file(1))]).unwrap();
        let b =
            Directory::try_from_entries([(name(b"b"), file(1)), (name(b"a"), link(b"x"))]).unwrap();
        assert_eq!(a.encode(), b.encode());
        assert_eq!(a.digest(), b.digest());
    }

    #[test]
    fn duplicate_insert_rejected_and_state_unchanged() {
        let mut d = Directory::new();
        d.insert(name(b"a"), link(b"x")).unwrap();
        assert_eq!(
            d.insert(name(b"a"), file(1)),
            Err(DirectoryError::DuplicateName(name(b"a")))
        );
        assert_eq!(d.len(), 1);
        assert_eq!(d.size(), 1);
        assert_eq!(d.get(b"a"), Some(&link(b"x")));
    }

    #[test]
    fn size_is_recursive() {
        let sub =
            Directory::try_from_entries([(name(b"f"), file(1)), (name(b"g"), file(2))]).unwrap();
        assert_eq!(sub.size(), 2);
        let top =
            Directory::try_from_entries([(name(b"sub"), sub.as_node()), (name(b"x"), file(3))])
                .unwrap();
        // sub (1) + its 2 descendants + x (1)
        assert_eq!(top.size(), 4);
        assert_eq!(top.len(), 2);
    }

    #[test]
    fn size_overflow_rejected() {
        let huge = Node::Directory {
            digest: DirectoryDigest::from_bytes([0; 32]),
            size: u64::MAX,
        };
        assert_eq!(
            Directory::new().insert(name(b"a"), huge),
            Err(DirectoryError::SizeOverflow)
        );
        let almost = Node::Directory {
            digest: DirectoryDigest::from_bytes([0; 32]),
            size: u64::MAX - 1,
        };
        let mut d = Directory::new();
        d.insert(name(b"a"), almost).unwrap();
        assert_eq!(d.size(), u64::MAX);
        assert_eq!(
            d.insert(name(b"b"), link(b"x")),
            Err(DirectoryError::SizeOverflow)
        );
        assert_eq!(d.len(), 1);
    }

    #[test]
    fn decode_size_overflow_rejected() {
        let mut d = Directory::new();
        d.insert(
            name(b"a"),
            Node::Directory {
                digest: DirectoryDigest::from_bytes([0; 32]),
                size: u64::MAX - 1,
            },
        )
        .unwrap();
        let mut bytes = d.encode();
        // Append a second entry by hand and bump the count.
        bytes[0] = 2;
        bytes.push(TAG_SYMLINK);
        put_bytes(&mut bytes, b"b");
        put_bytes(&mut bytes, b"x");
        assert_eq!(Directory::decode(&bytes), Err(DecodeError::SizeOverflow));
    }

    #[test]
    fn encoded_len_is_exact() {
        let d = Directory::try_from_entries([
            (name(b"a"), link(b"target")),
            (name(b"b"), file(1)),
            (name(b"c"), Directory::new().as_node()),
        ])
        .unwrap();
        assert_eq!(d.encoded_len(), d.encode().len());
    }

    #[test]
    fn decode_rejects_truncation_everywhere() {
        let d = Directory::try_from_entries([
            (name(b"a"), link(b"t")),
            (name(b"b"), file(1)),
            (name(b"c"), Directory::new().as_node()),
        ])
        .unwrap();
        let enc = d.encode();
        for end in 0..enc.len() {
            assert_eq!(
                Directory::decode(&enc[..end]),
                Err(DecodeError::UnexpectedEof),
                "cut at {end}"
            );
        }
        assert_eq!(Directory::decode(&enc).unwrap(), d);
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        let mut enc = Directory::new().encode();
        enc.extend_from_slice(b"xy");
        assert_eq!(Directory::decode(&enc), Err(DecodeError::TrailingBytes(2)));
    }

    #[test]
    fn decode_rejects_unknown_tag() {
        let mut b = Vec::new();
        put_u64(&mut b, 1);
        b.push(3);
        put_bytes(&mut b, b"a");
        assert_eq!(Directory::decode(&b), Err(DecodeError::UnknownTag(3)));
    }

    #[test]
    fn decode_rejects_unsorted_and_duplicates() {
        assert_eq!(
            Directory::decode(&raw_symlink_dir(&[(b"b", b"x"), (b"a", b"x")])),
            Err(DecodeError::Unsorted(name(b"a")))
        );
        assert_eq!(
            Directory::decode(&raw_symlink_dir(&[(b"a", b"x"), (b"a", b"y")])),
            Err(DecodeError::DuplicateName(name(b"a")))
        );
        // Prefix sorts first; high bytes sort after ASCII.
        assert!(Directory::decode(&raw_symlink_dir(&[(b"a", b"x"), (b"aa", b"x")])).is_ok());
        assert!(Directory::decode(&raw_symlink_dir(&[(b"z", b"x"), (b"\x80", b"x")])).is_ok());
    }

    #[test]
    fn decode_rejects_invalid_names() {
        for (n, e) in [
            (&b""[..], NameError::Empty),
            (b".", NameError::Dot),
            (b"..", NameError::DotDot),
            (b"a/b", NameError::Slash),
            (b"a\0", NameError::Nul),
            (&[b'x'; 256], NameError::TooLong(256)),
        ] {
            assert_eq!(
                Directory::decode(&raw_symlink_dir(&[(n, b"x")])),
                Err(DecodeError::Name(e))
            );
        }
    }

    #[test]
    fn decode_rejects_invalid_targets() {
        for (t, e) in [
            (&b""[..], SymlinkTargetError::Empty),
            (b"a\0", SymlinkTargetError::Nul),
            (&[b'x'; 4096], SymlinkTargetError::TooLong(4096)),
        ] {
            assert_eq!(
                Directory::decode(&raw_symlink_dir(&[(b"a", t)])),
                Err(DecodeError::SymlinkTarget(e))
            );
        }
    }

    #[test]
    fn decode_rejects_bad_exec_byte() {
        let d = Directory::try_from_entries([(name(b"f"), file(7))]).unwrap();
        let mut enc = d.encode();
        for bad in [2u8, 0xff] {
            *enc.last_mut().unwrap() = bad;
            assert_eq!(
                Directory::decode(&enc),
                Err(DecodeError::InvalidExecutable(bad))
            );
        }
    }

    #[test]
    fn decode_huge_count_or_length_does_not_allocate() {
        assert_eq!(
            Directory::decode(&u64::MAX.to_le_bytes()),
            Err(DecodeError::UnexpectedEof)
        );
        let mut b = Vec::new();
        put_u64(&mut b, 1);
        b.push(TAG_SYMLINK);
        put_u64(&mut b, u64::MAX);
        let err = Directory::decode(&b).unwrap_err();
        assert!(
            matches!(
                err,
                DecodeError::UnexpectedEof | DecodeError::LengthOverflow(_)
            ),
            "{err:?}"
        );
    }
}
