//! Nix archive (NAR) parser, writer and filesystem dumper.
//!
//! A NAR is Nix's canonical, deterministic serialisation of a filesystem object
//! (a regular file, a symlink or a directory tree). It deliberately omits
//! timestamps, ownership and all permission bits except "executable", so the
//! same tree always serialises to the same bytes. The SHA-256 of those bytes is
//! a store path's `narHash`, and their length its `narSize`.
//!
//! This crate mirrors upstream `nix:src/libutil/archive.cc` and
//! `nix:src/libutil/include/nix/util/archive.hh` exactly.
//!
//! # Wire format
//!
//! Everything is a sequence of *strings*: a `u64` little-endian length, the
//! bytes, then zero bytes up to the next multiple of 8 (`nix:src/libutil/serialise.cc`,
//! `readString`/`readPadding`). Regular file contents are encoded the same way,
//! as one (possibly huge) string. The grammar, in tokens:
//!
//! ```text
//! nar       = "nix-archive-1" node
//! node      = "(" "type" ( regular | symlink | directory ) ")"
//! regular   = "regular" [ "executable" "" ] "contents" <contents>
//! symlink   = "symlink" "target" <target>
//! directory = "directory" { "entry" "(" "name" <name> "node" node ")" }
//! ```
//!
//! # Strictness
//!
//! [`NarReader`] enforces the same rules as upstream `parseDump`:
//!
//! - padding must be zero;
//! - keyword tokens are at most 32 bytes (`narMaxTag`), names at most 255
//!   (`narMaxName`), symlink targets at most 4095 (`narMaxTarget`);
//! - entry names are non-empty, not `.` or `..`, contain no `/` or NUL, and are
//!   strictly increasing bytewise within a directory;
//! - symlink targets are non-empty and contain no NUL;
//! - the `executable` marker is followed by an empty string, and comes before
//!   `contents`;
//! - nodes may be nested at most [`NAR_MAX_DEPTH`] deep (`narMaxDepth`: the
//!   root is at depth 0 and a node at depth 64 is rejected).
//!
//! Like upstream, the reader stops right after the root node's closing `)`
//! and never reads further: trailing bytes are neither consumed nor rejected
//! (upstream's `trailingBytesRemainUnreadWithBothContentModes` test). Callers
//! that need "exactly one NAR" check for EOF themselves.
//!
//! Upstream's macOS-only case hack (`use-case-hack`) is off on Linux and is not
//! implemented.
//!
//! No length read from the input is ever used to size an allocation beyond
//! the small caps above: file contents are streamed through
//! [`NarReader::contents`].
//!
//! # Pieces
//!
//! - [`NarReader`]: strict pull-parser producing [`Event`]s.
//! - [`NarWriter`]: the mirror-image API, emitting canonical bytes.
//! - [`NarHasher`]: a read/write tee yielding narHash and narSize.
//! - [`dump_path`]: serialise a Linux filesystem object like `nix-store --dump`.
//! - [`copy_nar`]: validate a NAR while re-emitting it.
//! - [`tap`]: [`DumpReader`] (a dirfd-walk dump as a stream), [`NarTap`],
//!   [`AnyHasher`].
//! - [`git`]: Git object hashing of filesystem trees.

mod dump;
mod error;
pub mod git;
mod hasher;
mod reader;
pub mod tap;
mod wire;
mod writer;

pub use dump::dump_path;
pub use error::{InvalidName, Lossy, NarError};
pub use hasher::NarHasher;
pub use reader::{Contents, Event, NarReader};
pub use tap::{AnyHasher, DumpOptions, DumpReader, NarTap, TapReader};
pub use writer::NarWriter;

/// The NAR magic, `narVersionMagic1`.
pub const NAR_MAGIC: &[u8] = b"nix-archive-1";

/// Maximum node nesting depth (`narMaxDepth` in `archive.hh`).
///
/// A node at depth `NAR_MAX_DEPTH` (the root being at depth 0) is rejected by
/// both the parser and the dumper.
pub const NAR_MAX_DEPTH: usize = 64;

/// Maximum length of a keyword token (`narMaxTag` in `archive.cc`).
pub const NAR_MAX_TAG: u64 = 32;

/// Maximum length of an entry name (`narMaxName` in `archive.cc`).
pub const NAR_MAX_NAME: u64 = 255;

/// Maximum length of a symlink target (`narMaxTarget` in `archive.cc`).
pub const NAR_MAX_TARGET: u64 = 4095;

/// Parse a whole NAR from `reader` and write it to `writer` unchanged.
///
/// Because the parser is strict and the writer canonical, the output is
/// byte-identical to the input for every NAR the parser accepts (upstream
/// `copyNAR`). Returns the inner writer.
pub fn copy_nar<R: std::io::Read, W: std::io::Write>(reader: R, writer: W) -> Result<W, NarError> {
    let mut r = NarReader::new(reader);
    let mut w = NarWriter::new(writer)?;
    while let Some(ev) = r.next_event()? {
        match ev {
            Event::Directory => w.directory()?,
            Event::Entry { name } => w.entry(&name)?,
            Event::File { executable, size } => {
                w.file(executable, size)?;
                std::io::copy(&mut r.contents(), &mut w).map_err(NarError::from_io)?;
            }
            Event::Symlink { target } => w.symlink(&target)?,
            Event::EndDirectory => w.end_directory()?,
        }
    }
    w.finish()
}
