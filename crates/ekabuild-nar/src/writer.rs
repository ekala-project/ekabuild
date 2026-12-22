//! Canonical NAR writer, the mirror image of [`crate::NarReader`].

use std::io::{self, Write};

use crate::error::Lossy;
use crate::wire::{write_padding, write_string, write_strings};
use crate::{InvalidName, NAR_MAGIC, NAR_MAX_DEPTH, NAR_MAX_NAME, NAR_MAX_TARGET, NarError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// A node is expected next.
    Node,
    /// Inside a regular file's contents.
    FileBody { size: u64, remaining: u64 },
    /// Inside a directory: an entry or the directory's end is next.
    DirBody,
    /// The root node is complete.
    Done,
    /// A previous call failed; the output is unusable.
    Failed,
}

/// Writes a NAR from the same events [`crate::NarReader`] produces.
///
/// Call [`directory`](Self::directory), [`entry`](Self::entry),
/// [`file`](Self::file) (then write exactly `size` bytes of contents through
/// the [`Write`] impl), [`symlink`](Self::symlink) and
/// [`end_directory`](Self::end_directory) in stream order, then
/// [`finish`](Self::finish). Every call validates the structure with the same
/// rules as the parser (names valid and strictly increasing, symlink targets,
/// depth), so the output is always a NAR the parser accepts and is
/// byte-identical to `nix-store --dump` for the same tree.
#[derive(Debug)]
pub struct NarWriter<W> {
    inner: W,
    state: State,
    /// Previous entry name of each open directory.
    dirs: Vec<Vec<u8>>,
}

impl<W: Write> NarWriter<W> {
    /// Start a NAR, writing the magic.
    pub fn new(mut inner: W) -> Result<Self, NarError> {
        write_string(&mut inner, NAR_MAGIC)?;
        Ok(Self {
            inner,
            state: State::Node,
            dirs: Vec::new(),
        })
    }

    pub fn get_ref(&self) -> &W {
        &self.inner
    }

    /// Whether the root node is complete.
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// Run `f`, poisoning the writer if it fails.
    fn guard<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, NarError>,
    ) -> Result<T, NarError> {
        if self.state == State::Failed {
            return Err(NarError::WriterState("writer used after an error"));
        }
        let res = f(self);
        if res.is_err() {
            self.state = State::Failed;
        }
        res
    }

    /// Close a regular file whose contents are complete.
    fn settle(&mut self) -> Result<(), NarError> {
        if let State::FileBody { size, remaining } = self.state {
            if remaining != 0 {
                return Err(NarError::SizeMismatch { expected: size });
            }
            write_padding(&mut self.inner, size)?;
            self.close_node()?;
        }
        Ok(())
    }

    /// Write a node's closing `)`, and its entry's if it has one.
    fn close_node(&mut self) -> Result<(), NarError> {
        if self.dirs.is_empty() {
            write_string(&mut self.inner, b")")?;
            self.state = State::Done;
        } else {
            write_strings(&mut self.inner, &[b")", b")"])?;
            self.state = State::DirBody;
        }
        Ok(())
    }

    fn begin_node(&mut self) -> Result<(), NarError> {
        self.settle()?;
        if self.state != State::Node {
            return Err(NarError::WriterState("a node is not expected here"));
        }
        if self.dirs.len() >= NAR_MAX_DEPTH {
            return Err(NarError::TooDeep);
        }
        Ok(())
    }

    /// Start a directory node; close it with [`end_directory`](Self::end_directory).
    pub fn directory(&mut self) -> Result<(), NarError> {
        self.guard(|w| {
            w.begin_node()?;
            write_strings(&mut w.inner, &[b"(", b"type", b"directory"])?;
            w.dirs.push(Vec::new());
            w.state = State::DirBody;
            Ok(())
        })
    }

    /// Start an entry of the current directory; its node must follow.
    pub fn entry(&mut self, name: &[u8]) -> Result<(), NarError> {
        self.guard(|w| {
            w.settle()?;
            if w.state != State::DirBody {
                return Err(NarError::WriterState(
                    "an entry is only allowed in a directory",
                ));
            }
            if name.len() as u64 > NAR_MAX_NAME {
                return Err(NarError::StringTooLong);
            }
            if let Some(problem) = InvalidName::check(name) {
                return Err(NarError::InvalidName {
                    name: Lossy(name.to_vec()),
                    problem,
                });
            }
            let Some(prev) = w.dirs.last_mut() else {
                return Err(NarError::WriterState(
                    "an entry is only allowed in a directory",
                ));
            };
            if name <= prev.as_slice() {
                return Err(NarError::NotSorted);
            }
            prev.clear();
            prev.extend_from_slice(name);
            write_strings(&mut w.inner, &[b"entry", b"(", b"name", name, b"node"])?;
            w.state = State::Node;
            Ok(())
        })
    }

    /// End the current directory.
    pub fn end_directory(&mut self) -> Result<(), NarError> {
        self.guard(|w| {
            w.settle()?;
            if w.state != State::DirBody || w.dirs.pop().is_none() {
                return Err(NarError::WriterState("no directory to end"));
            }
            w.close_node()
        })
    }

    /// Start a regular file node of `size` bytes; write exactly that many bytes
    /// of contents through the [`Write`] impl next.
    pub fn file(&mut self, executable: bool, size: u64) -> Result<(), NarError> {
        self.guard(|w| {
            w.begin_node()?;
            if executable {
                write_strings(
                    &mut w.inner,
                    &[b"(", b"type", b"regular", b"executable", b"", b"contents"],
                )?;
            } else {
                write_strings(&mut w.inner, &[b"(", b"type", b"regular", b"contents"])?;
            }
            w.inner
                .write_all(&size.to_le_bytes())
                .map_err(NarError::from_io)?;
            w.state = State::FileBody {
                size,
                remaining: size,
            };
            Ok(())
        })
    }

    /// Write a symlink node.
    pub fn symlink(&mut self, target: &[u8]) -> Result<(), NarError> {
        self.guard(|w| {
            w.begin_node()?;
            if target.len() as u64 > NAR_MAX_TARGET {
                return Err(NarError::StringTooLong);
            }
            if target.is_empty() || target.contains(&0) {
                return Err(NarError::InvalidSymlinkTarget);
            }
            write_strings(
                &mut w.inner,
                &[b"(", b"type", b"symlink", b"target", target],
            )?;
            w.close_node()
        })
    }

    /// Check that the NAR is complete and return the inner writer (not flushed).
    pub fn finish(mut self) -> Result<W, NarError> {
        self.guard(|w| {
            w.settle()?;
            if w.state != State::Done {
                return Err(NarError::WriterState("NAR is incomplete"));
            }
            Ok(())
        })?;
        Ok(self.inner)
    }

    fn write_contents(&mut self, buf: &[u8]) -> Result<usize, NarError> {
        self.guard(|w| {
            let State::FileBody { size, remaining } = w.state else {
                if buf.is_empty() {
                    return Ok(0);
                }
                return Err(NarError::WriterState("contents written outside a file"));
            };
            if buf.len() as u64 > remaining {
                return Err(NarError::SizeMismatch { expected: size });
            }
            w.inner.write_all(buf).map_err(NarError::from_io)?;
            w.state = State::FileBody {
                size,
                remaining: remaining - buf.len() as u64,
            };
            Ok(buf.len())
        })
    }
}

/// Writes the contents of the current regular file (after
/// [`NarWriter::file`]). Writing more than the announced size, or outside a
/// file, is an error.
impl<W: Write> Write for NarWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_contents(buf).map_err(NarError::into_io)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
