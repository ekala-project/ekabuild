//! Strict NAR pull-parser (upstream `parseDump` in `nix:src/libutil/archive.cc`).

use std::io::{self, Read};

use crate::error::Lossy;
use crate::wire::{read_padding, read_string, read_u64};
use crate::{
    InvalidName, NAR_MAGIC, NAR_MAX_DEPTH, NAR_MAX_NAME, NAR_MAX_TAG, NAR_MAX_TARGET, NarError,
};

/// One step of a NAR, in stream order.
///
/// A node is one of `Directory`, `File` or `Symlink`. A `Directory` is
/// followed by zero or more `Entry` events, each immediately followed by the
/// entry's node, and is closed by `EndDirectory`. After `File`, the file's
/// contents can be read through [`NarReader::contents`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Directory,
    /// A directory entry; its node follows.
    Entry {
        name: Vec<u8>,
    },
    File {
        executable: bool,
        size: u64,
    },
    Symlink {
        target: Vec<u8>,
    },
    EndDirectory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Nothing read yet.
    Magic,
    /// A node is expected next.
    Node,
    /// Inside a regular file's contents.
    FileBody { size: u64, remaining: u64 },
    /// The node's own closing `)` is next.
    NodeClose,
    /// A node has been closed entirely.
    NodeDone,
    /// Inside a directory: `entry` or `)` is next.
    DirBody,
    /// The root node is complete.
    Done,
    /// A previous call failed; the stream position is unknown.
    Failed,
}

/// Strict pull-parser over a NAR stream.
///
/// Call [`next_event`](Self::next_event) until it returns `Ok(None)`. The
/// reader never consumes bytes past the root node, and never allocates more
/// than [`NAR_MAX_TARGET`] bytes for any single token.
#[derive(Debug)]
pub struct NarReader<R> {
    inner: R,
    state: State,
    /// Previous entry name of each open directory; its length is the depth
    /// of the next node.
    dirs: Vec<Vec<u8>>,
}

impl<R: Read> NarReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            state: State::Magic,
            dirs: Vec::new(),
        }
    }

    /// Whether the root node has been completely parsed.
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    /// The underlying reader, positioned right after the last byte consumed.
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// The contents of the regular file announced by the last
    /// [`Event::File`]. Reading past the end returns EOF; a short underlying
    /// stream is an [`io::ErrorKind::UnexpectedEof`] error.
    ///
    /// Not reading all of it is fine: [`next_event`](Self::next_event) skips
    /// the rest. Outside a file, the reader is empty.
    pub fn contents(&mut self) -> Contents<'_, R> {
        Contents { nar: self }
    }

    /// The next event, or `None` after the root node is complete.
    ///
    /// After an error, every further call fails too.
    pub fn next_event(&mut self) -> Result<Option<Event>, NarError> {
        if self.state == State::Failed {
            return Err(NarError::Poisoned);
        }
        let res = self.step();
        if res.is_err() {
            self.state = State::Failed;
        }
        res
    }

    fn expect_tag(&mut self, expected: &'static str) -> Result<(), NarError> {
        let tag = read_string(&mut self.inner, NAR_MAX_TAG)?;
        if tag != expected.as_bytes() {
            return Err(NarError::UnexpectedTag {
                expected,
                got: Lossy(tag),
            });
        }
        Ok(())
    }

    fn step(&mut self) -> Result<Option<Event>, NarError> {
        loop {
            match self.state {
                State::Failed => return Err(NarError::Poisoned),
                State::Done => return Ok(None),
                State::Magic => {
                    let magic = match read_string(&mut self.inner, NAR_MAGIC.len() as u64) {
                        Ok(m) => m,
                        Err(e @ (NarError::Truncated | NarError::Io(_))) => return Err(e),
                        Err(_) => return Err(NarError::NotNar),
                    };
                    if magic != NAR_MAGIC {
                        return Err(NarError::NotNar);
                    }
                    self.state = State::Node;
                }
                State::Node => return self.node().map(Some),
                State::FileBody { size, remaining } => {
                    let skipped = io::copy(&mut (&mut self.inner).take(remaining), &mut io::sink())
                        .map_err(NarError::from_io)?;
                    if skipped != remaining {
                        return Err(NarError::Truncated);
                    }
                    read_padding(&mut self.inner, size)?;
                    self.state = State::NodeClose;
                }
                State::NodeClose => {
                    self.expect_tag(")")?;
                    self.state = State::NodeDone;
                }
                State::NodeDone => {
                    if self.dirs.is_empty() {
                        self.state = State::Done;
                        return Ok(None);
                    }
                    // Close the enclosing `entry (`.
                    self.expect_tag(")")?;
                    self.state = State::DirBody;
                }
                State::DirBody => {
                    let tag = read_string(&mut self.inner, NAR_MAX_TAG)?;
                    if tag == b")" {
                        self.dirs.pop();
                        self.state = State::NodeDone;
                        return Ok(Some(Event::EndDirectory));
                    }
                    if tag != b"entry" {
                        return Err(NarError::UnexpectedTag {
                            expected: "entry' or ')",
                            got: Lossy(tag),
                        });
                    }
                    self.expect_tag("(")?;
                    self.expect_tag("name")?;
                    let name = read_string(&mut self.inner, NAR_MAX_NAME)?;
                    if let Some(problem) = InvalidName::check(&name) {
                        return Err(NarError::InvalidName {
                            name: Lossy(name),
                            problem,
                        });
                    }
                    let Some(prev) = self.dirs.last_mut() else {
                        return Err(NarError::NotNar);
                    };
                    // The first entry's predecessor is empty, which sorts
                    // before every valid (non-empty) name.
                    if name <= *prev {
                        return Err(NarError::NotSorted);
                    }
                    prev.clone_from(&name);
                    self.expect_tag("node")?;
                    self.state = State::Node;
                    return Ok(Some(Event::Entry { name }));
                }
            }
        }
    }

    fn node(&mut self) -> Result<Event, NarError> {
        if self.dirs.len() >= NAR_MAX_DEPTH {
            return Err(NarError::TooDeep);
        }
        self.expect_tag("(")?;
        self.expect_tag("type")?;
        let ty = read_string(&mut self.inner, NAR_MAX_TAG)?;
        match &ty[..] {
            b"regular" => {
                let mut tag = read_string(&mut self.inner, NAR_MAX_TAG)?;
                let mut executable = false;
                if tag == b"executable" {
                    // Upstream reads this with a cap of 0, so any non-empty
                    // value fails as "string is too long".
                    read_string(&mut self.inner, 0)?;
                    executable = true;
                    tag = read_string(&mut self.inner, NAR_MAX_TAG)?;
                }
                if tag != b"contents" {
                    return Err(NarError::UnexpectedTag {
                        expected: "contents",
                        got: Lossy(tag),
                    });
                }
                let size = read_u64(&mut self.inner)?;
                self.state = State::FileBody {
                    size,
                    remaining: size,
                };
                Ok(Event::File { executable, size })
            }
            b"directory" => {
                self.dirs.push(Vec::new());
                self.state = State::DirBody;
                Ok(Event::Directory)
            }
            b"symlink" => {
                self.expect_tag("target")?;
                let target = read_string(&mut self.inner, NAR_MAX_TARGET)?;
                if target.is_empty() || target.contains(&0) {
                    return Err(NarError::InvalidSymlinkTarget);
                }
                self.state = State::NodeClose;
                Ok(Event::Symlink { target })
            }
            _ => Err(NarError::UnknownType(Lossy(ty))),
        }
    }

    fn read_contents(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let State::FileBody { size, remaining } = self.state else {
            return Ok(0);
        };
        if remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let n = match self.inner.read(&mut buf[..want]) {
            Ok(0) => {
                self.state = State::Failed;
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
            Err(e) => {
                self.state = State::Failed;
                return Err(e);
            }
        };
        self.state = State::FileBody {
            size,
            remaining: remaining - n as u64,
        };
        Ok(n)
    }
}

/// Bounded reader over one regular file's contents; see
/// [`NarReader::contents`].
#[derive(Debug)]
pub struct Contents<'a, R> {
    nar: &'a mut NarReader<R>,
}

impl<R: Read> Contents<'_, R> {
    /// Bytes of the current file not yet read.
    pub fn remaining(&self) -> u64 {
        match self.nar.state {
            State::FileBody { remaining, .. } => remaining,
            _ => 0,
        }
    }
}

impl<R: Read> Read for Contents<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.nar.read_contents(buf)
    }
}
