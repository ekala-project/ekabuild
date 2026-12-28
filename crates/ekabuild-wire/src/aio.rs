//! Async primitives over [`tokio::io::AsyncRead`] / [`tokio::io::AsyncWrite`].
//!
//! The byte layouts are those of [`crate::primitives`] (upstream
//! `nix:src/libutil/serialise.cc`). Composite values are not decoded by
//! hand-written async code: [`read_shaped`] copies the *raw wire bytes* of a
//! value of a known [`Shape`] (a tree of `u64`s, strings, sequences and
//! tuples) into a buffer, and the synchronous [`WireDecode`] impl then
//! decodes that buffer. Every encoding therefore stays byte-exact with the
//! sync codecs that the upstream golden vectors check.
//!
//! Streams:
//!
//! - [`FramedSource`]: the reader side of upstream's `FramedSource`
//!   (`nix:src/libutil/include/nix/util/serialise.hh:659-718`), as an
//!   [`AsyncRead`];
//! - [`write_framed`]: the writer side (`FramedSink`, `serialise.hh:726-761`);
//! - [`NarSource`]: a raw, self-delimiting NAR placed directly in the stream
//!   (legacy `AddToStore` < 1.25 and `AddToStoreNar` < 1.21). It passes the
//!   bytes through unchanged while parsing the NAR grammar incrementally
//!   ([`NarScanner`]), so it stops exactly at the end of the archive without
//!   buffering it, as upstream's `TeeSource` + `parseDump` does
//!   (`nix:src/libstore/daemon.cc:509-525`, `:1007-1012`).
//!
//! Allocations are bounded: string lengths are checked against a limit
//! before anything is read, buffers grow with the data actually received,
//! and [`read_shaped`] caps the total size of a value.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::codec::{WireContext, WireDecode};
use crate::error::{Result, WireError};

/// Read a raw little-endian `u64`.
pub async fn read_u64<R: AsyncRead + Unpin + ?Sized>(r: &mut R) -> Result<u64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf).await?;
    Ok(u64::from_le_bytes(buf))
}

/// `readNum<T>` with `T::max == max`.
pub async fn read_num_max<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    max: u64,
    ty: &'static str,
) -> Result<u64> {
    let n = read_u64(r).await?;
    if n > max {
        return Err(WireError::IntegerTooLarge { value: n, ty });
    }
    Ok(n)
}

/// `readInt`, i.e. `readNum<unsigned int>`.
pub async fn read_u32<R: AsyncRead + Unpin + ?Sized>(r: &mut R) -> Result<u32> {
    Ok(read_num_max(r, u32::MAX.into(), "unsigned int").await? as u32)
}

/// `readNum<bool>`: only 0 and 1 are accepted.
pub async fn read_bool<R: AsyncRead + Unpin + ?Sized>(r: &mut R) -> Result<bool> {
    Ok(read_num_max(r, 1, "bool").await? == 1)
}

fn padding(len: u64) -> u64 {
    (8 - len % 8) % 8
}

/// Append exactly `len` bytes from `r` to `out`, growing with the data
/// received rather than with `len`.
async fn copy_exact<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    len: u64,
    out: &mut Vec<u8>,
) -> Result<()> {
    let got = (&mut *r).take(len).read_to_end(out).await?;
    if got as u64 != len {
        return Err(WireError::Truncated);
    }
    Ok(())
}

/// Read a length-prefixed, zero-padded byte string of at most `max` bytes
/// (`readString`, `nix:src/libutil/serialise.cc:597-632`).
pub async fn read_bytes<R: AsyncRead + Unpin + ?Sized>(r: &mut R, max: u64) -> Result<Vec<u8>> {
    let len = read_u64(r).await?;
    if len > max {
        return Err(WireError::StringTooLong { len, max });
    }
    let mut buf = Vec::new();
    copy_exact(r, len, &mut buf).await?;
    let pad = padding(len) as usize;
    if pad > 0 {
        let mut zero = [0u8; 8];
        r.read_exact(&mut zero[..pad]).await?;
        if zero.iter().any(|&b| b != 0) {
            return Err(WireError::NonZeroPadding);
        }
    }
    Ok(buf)
}

/// Read a length-prefixed string that must be UTF-8.
pub async fn read_string<R: AsyncRead + Unpin + ?Sized>(r: &mut R, max: u64) -> Result<String> {
    String::from_utf8(read_bytes(r, max).await?).map_err(|_| WireError::InvalidUtf8)
}

/// Read a length-prefixed human-readable text (a log line, an error
/// message): upstream's `std::string` is bytes, and a builder's output need
/// not be UTF-8, so invalid sequences become U+FFFD instead of failing the
/// connection.
pub async fn read_text<R: AsyncRead + Unpin + ?Sized>(r: &mut R, max: u64) -> Result<String> {
    Ok(String::from_utf8_lossy(&read_bytes(r, max).await?).into_owned())
}

/// Write `bytes` and flush.
pub async fn write_all_flush<W: AsyncWrite + Unpin + ?Sized>(
    w: &mut W,
    bytes: &[u8],
) -> Result<()> {
    w.write_all(bytes).await?;
    w.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Shapes
// ---------------------------------------------------------------------------

/// The wire structure of a value: enough to find where it ends without
/// interpreting it. Every Nix protocol value is built from these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// An 8-byte number (integers, booleans, enums, tags).
    U64,
    /// A length-prefixed, padded string.
    Str,
    /// A `u64` count followed by that many elements (lists, sets, maps with
    /// a [`Shape::Tuple`] element).
    Seq(&'static Shape),
    /// Fields concatenated with no prefix. Must not be empty.
    Tuple(&'static [Shape]),
}

/// Shapes of common values.
pub mod shapes {
    use super::Shape;

    /// `StorePath`, `std::optional<StorePath>`, `ContentAddress`,
    /// `Signature`, `DerivedPath` (worker), any string.
    pub const STR: Shape = Shape::Str;
    /// Any number.
    pub const U64: Shape = Shape::U64;
    /// `StorePathSet`, `std::set<Signature>`, `Strings`, `std::vector<DerivedPath>`.
    pub const STRS: Shape = Shape::Seq(&Shape::Str);
    /// `std::map<std::string, std::string>` and friends.
    pub const STR_MAP: Shape = Shape::Seq(&Shape::Tuple(&[Shape::Str, Shape::Str]));
    /// `DrvOutput` with `realisation-with-path-not-hash`.
    pub const DRV_OUTPUT: Shape = Shape::Tuple(&[Shape::Str, Shape::Str]);
    /// `Realisation` with `realisation-with-path-not-hash`.
    pub const REALISATION: Shape =
        Shape::Tuple(&[Shape::Str, Shape::Str, Shape::Str, Shape::Seq(&Shape::Str)]);
    /// `ValidPathInfo` at worker protocol >= 1.16.
    pub const VALID_PATH_INFO_1_16: Shape = Shape::Tuple(&[
        Shape::Str,
        Shape::Str,
        Shape::Str,
        Shape::Seq(&Shape::Str),
        Shape::U64,
        Shape::U64,
        Shape::U64,
        Shape::Seq(&Shape::Str),
        Shape::Str,
    ]);
}

/// Limits for [`read_shaped`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadLimits {
    /// Longest single string.
    pub max_string: u64,
    /// Largest raw value in total.
    pub max_total: u64,
}

impl Default for ReadLimits {
    fn default() -> Self {
        Self {
            max_string: crate::primitives::DEFAULT_MAX_STRING_LEN,
            max_total: 256 << 20,
        }
    }
}

/// Copy the raw wire bytes of one value of `shape` from `r` to the end of
/// `out`. Nothing is validated beyond the structure and the limits; decode
/// the bytes with [`WireDecode`] (see [`read_value`]).
///
/// Iterative, so a deeply nested shape can't overflow the stack; a huge
/// element count costs at least 8 bytes of input per element and is
/// bounded by [`ReadLimits::max_total`].
pub async fn read_shaped<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    shape: &'static Shape,
    limits: ReadLimits,
    out: &mut Vec<u8>,
) -> Result<()> {
    enum Item {
        One(&'static Shape),
        Repeat(&'static Shape, u64),
    }
    let start = out.len();
    let too_large = |len: usize| WireError::ValueTooLarge {
        len: (len - start) as u64,
        max: limits.max_total,
    };
    let mut stack = vec![Item::One(shape)];
    while let Some(item) = stack.pop() {
        let shape = match item {
            Item::One(s) => s,
            Item::Repeat(_, 0) => continue,
            Item::Repeat(s, n) => {
                stack.push(Item::Repeat(s, n - 1));
                s
            }
        };
        if (out.len() - start) as u64 + 8 > limits.max_total {
            return Err(too_large(out.len() + 8));
        }
        match shape {
            Shape::U64 => {
                let n = read_u64(r).await?;
                out.extend_from_slice(&n.to_le_bytes());
            }
            Shape::Str => {
                let len = read_u64(r).await?;
                if len > limits.max_string {
                    return Err(WireError::StringTooLong {
                        len,
                        max: limits.max_string,
                    });
                }
                out.extend_from_slice(&len.to_le_bytes());
                let body = len + padding(len);
                if (out.len() - start) as u64 + body > limits.max_total {
                    return Err(WireError::ValueTooLarge {
                        len: (out.len() - start) as u64 + body,
                        max: limits.max_total,
                    });
                }
                copy_exact(r, body, out).await?;
            }
            Shape::Seq(elem) => {
                let n = read_u64(r).await?;
                out.extend_from_slice(&n.to_le_bytes());
                if !matches!(elem, Shape::Tuple(t) if t.is_empty()) {
                    stack.push(Item::Repeat(elem, n));
                }
            }
            Shape::Tuple(items) => {
                for item in items.iter().rev() {
                    stack.push(Item::One(item));
                }
            }
        }
    }
    Ok(())
}

/// Read a value of `shape` and decode it with the synchronous codec; the
/// codec must consume exactly the bytes read.
pub async fn read_value<T: WireDecode, R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    ctx: &WireContext,
    shape: &'static Shape,
    limits: ReadLimits,
) -> Result<T> {
    let mut buf = Vec::new();
    read_shaped(r, shape, limits, &mut buf).await?;
    ctx.decode_exact(&buf)
}

// ---------------------------------------------------------------------------
// Framed streams
// ---------------------------------------------------------------------------

/// Upstream `FramedSource` frame length: `readInt` (`u32`).
const MAX_FRAME_WIRE: u64 = u32::MAX as u64;

/// Reads a framed stream (`FramedSource`,
/// `nix:src/libutil/include/nix/util/serialise.hh:659-718`): `u64` chunk
/// lengths each followed by that many raw bytes (no padding), terminated by
/// a zero length. After the terminator it reports end of file.
///
/// Frame lengths are read with `readInt` upstream, so lengths above
/// `u32::MAX` are rejected; lengths above `max_frame` are rejected too. No
/// buffer is allocated from a frame length: bytes go straight to the
/// caller's buffer.
#[derive(Debug)]
pub struct FramedSource<R> {
    inner: R,
    remaining: u64,
    eof: bool,
    header: [u8; 8],
    header_len: usize,
    max_frame: u64,
}

impl<R: AsyncRead + Unpin> FramedSource<R> {
    pub fn new(inner: R, max_frame: u64) -> Self {
        Self {
            inner,
            remaining: 0,
            eof: false,
            header: [0; 8],
            header_len: 0,
            max_frame: max_frame.min(MAX_FRAME_WIRE),
        }
    }

    /// Whether the terminating zero frame has been read.
    pub fn is_finished(&self) -> bool {
        self.eof
    }

    /// Skip to the end of the stream, as upstream's destructor does.
    pub async fn drain(&mut self) -> io::Result<u64> {
        tokio::io::copy(self, &mut tokio::io::sink()).await
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}

/// Fill `buf` with up to `limit` bytes from `inner` without `unsafe`.
pub(crate) fn poll_read_limited<R: AsyncRead + Unpin + ?Sized>(
    inner: &mut R,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
    limit: u64,
) -> Poll<io::Result<usize>> {
    let want = usize::try_from(limit)
        .unwrap_or(usize::MAX)
        .min(buf.remaining());
    let dst = buf.initialize_unfilled_to(want);
    let mut sub = ReadBuf::new(dst);
    ready!(Pin::new(inner).poll_read(cx, &mut sub))?;
    let n = sub.filled().len();
    buf.advance(n);
    Poll::Ready(Ok(n))
}

impl<R: AsyncRead + Unpin> AsyncRead for FramedSource<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while this.remaining == 0 {
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            while this.header_len < 8 {
                let mut hb = ReadBuf::new(&mut this.header[this.header_len..]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut hb))?;
                let n = hb.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.header_len += n;
            }
            this.header_len = 0;
            let len = u64::from_le_bytes(this.header);
            if len == 0 {
                this.eof = true;
                return Poll::Ready(Ok(()));
            }
            if len > this.max_frame {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("frame of {len} bytes exceeds limit {}", this.max_frame),
                )));
            }
            this.remaining = len;
        }
        let n = ready!(poll_read_limited(&mut this.inner, cx, buf, this.remaining))?;
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        this.remaining -= n as u64;
        Poll::Ready(Ok(()))
    }
}

/// Write `data` as a complete framed stream (`FramedSink`) with chunks of
/// at most `chunk_size` bytes, including the zero terminator.
pub async fn write_framed<W: AsyncWrite + Unpin + ?Sized>(
    w: &mut W,
    data: &[u8],
    chunk_size: usize,
) -> Result<()> {
    for chunk in data.chunks(chunk_size.max(1)) {
        w.write_all(&(chunk.len() as u64).to_le_bytes()).await?;
        w.write_all(chunk).await?;
    }
    w.write_all(&0u64.to_le_bytes()).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Raw NARs
// ---------------------------------------------------------------------------

/// `narMaxTag` (`nix:src/libutil/archive.cc:189`).
const NAR_MAX_TAG: u64 = 32;
/// `narMaxName` (`archive.cc:192`).
const NAR_MAX_NAME: u64 = 255;
/// `narMaxTarget` (`archive.cc:193`).
const NAR_MAX_TARGET: u64 = 4095;
/// `narMaxDepth`: the root is at depth 0 and a node at depth 64 is rejected
/// (`archive.cc:183`).
const NAR_MAX_DEPTH: u32 = 64;
const NAR_MAGIC: &[u8] = b"nix-archive-1";

/// What the next string of a NAR must be (`parse`,
/// `nix:src/libutil/archive.cc:181-300`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Magic,
    Open,
    TypeKw,
    TypeVal,
    /// After `regular`: `executable` or `contents`.
    RegularTag,
    /// The empty string after `executable`.
    ExecutableValue,
    /// `contents` after `executable ""`.
    ContentsKw,
    /// File contents (opaque).
    Contents,
    /// `)` closing a regular file or symlink node.
    Close,
    TargetKw,
    /// Symlink target (opaque).
    Target,
    /// `entry` or `)` in a directory.
    DirTag,
    EntryOpen,
    NameKw,
    /// Entry name (opaque).
    Name,
    NodeKw,
    /// `)` closing a directory entry.
    EntryClose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Reading a string's length prefix.
    Len {
        have: u8,
    },
    /// Reading a short keyword string (`len` bytes + padding).
    Token {
        len: u64,
        total: u64,
    },
    /// Skipping an opaque string's bytes and padding.
    Skip {
        remaining: u64,
    },
    Done,
}

/// Incremental NAR grammar tracker: fed the bytes of a stream, it knows
/// how many more bytes belong to the archive.
///
/// Keywords are checked exactly (tags at most `narMaxTag` bytes, padding
/// zero); names and symlink targets are length-checked; file contents are
/// skipped. Name validity and ordering are left to the NAR parser that
/// eventually consumes the bytes: this only finds the boundary, and fails on
/// anything upstream's `parseDump` would reject before that point
/// structurally.
#[derive(Debug, Clone)]
pub struct NarScanner {
    phase: Phase,
    expect: Expect,
    depth: u32,
    len_buf: [u8; 8],
    token: Vec<u8>,
}

impl Default for NarScanner {
    fn default() -> Self {
        Self::new()
    }
}

fn bad_archive(msg: impl Into<String>) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("bad archive: {}", msg.into()),
    )
}

impl NarScanner {
    pub fn new() -> Self {
        Self {
            phase: Phase::Len { have: 0 },
            expect: Expect::Magic,
            depth: 0,
            len_buf: [0; 8],
            token: Vec::new(),
        }
    }

    /// Whether the root node's closing `)` has been seen.
    pub fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// How many bytes may be fed before the scanner must look at them
    /// (0 when done).
    pub fn max_chunk(&self) -> u64 {
        match self.phase {
            Phase::Len { have } => 8 - u64::from(have),
            Phase::Token { total, .. } => total - self.token.len() as u64,
            Phase::Skip { remaining } => remaining,
            Phase::Done => 0,
        }
    }

    /// Feed at most [`NarScanner::max_chunk`] bytes.
    pub fn feed(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let take = (self.max_chunk() as usize).min(data.len());
            if take == 0 {
                return Err(bad_archive("data after the end of the archive"));
            }
            let (chunk, rest) = data.split_at(take);
            data = rest;
            match self.phase {
                Phase::Len { have } => {
                    let have = usize::from(have);
                    self.len_buf[have..have + take].copy_from_slice(chunk);
                    let have = have + take;
                    if have < 8 {
                        self.phase = Phase::Len { have: have as u8 };
                    } else {
                        self.on_len(u64::from_le_bytes(self.len_buf))?;
                    }
                }
                Phase::Token { len, total } => {
                    self.token.extend_from_slice(chunk);
                    if self.token.len() as u64 == total {
                        let len = len as usize;
                        if self.token[len..].iter().any(|&b| b != 0) {
                            return Err(bad_archive("non-zero padding"));
                        }
                        self.token.truncate(len);
                        let tok = std::mem::take(&mut self.token);
                        self.on_token(&tok)?;
                    }
                }
                Phase::Skip { remaining } => {
                    let remaining = remaining - take as u64;
                    if remaining == 0 {
                        self.on_opaque_done();
                    } else {
                        self.phase = Phase::Skip { remaining };
                    }
                }
                Phase::Done => return Err(bad_archive("data after the end of the archive")),
            }
        }
        Ok(())
    }

    fn on_len(&mut self, len: u64) -> io::Result<()> {
        let opaque_max = match self.expect {
            Expect::Contents => Some(u64::MAX - 8),
            Expect::Target => Some(NAR_MAX_TARGET),
            Expect::Name => Some(NAR_MAX_NAME),
            _ => None,
        };
        if let Some(max) = opaque_max {
            if len > max {
                return Err(bad_archive("string is too long"));
            }
            let total = len + padding(len);
            if total == 0 {
                self.on_opaque_done();
            } else {
                self.phase = Phase::Skip { remaining: total };
            }
            return Ok(());
        }
        let max = match self.expect {
            Expect::Magic => NAR_MAGIC.len() as u64,
            Expect::ExecutableValue => 0,
            _ => NAR_MAX_TAG,
        };
        if len > max {
            return Err(if self.expect == Expect::Magic {
                bad_archive("input doesn't look like a Nix archive")
            } else {
                bad_archive("string is too long")
            });
        }
        if len == 0 {
            return self.on_token(&[]);
        }
        self.token.clear();
        self.phase = Phase::Token {
            len,
            total: len + padding(len),
        };
        Ok(())
    }

    fn on_opaque_done(&mut self) {
        self.phase = Phase::Len { have: 0 };
        self.expect = match self.expect {
            Expect::Contents | Expect::Target => Expect::Close,
            _ => Expect::NodeKw,
        };
    }

    fn close_node(&mut self) {
        if self.depth == 0 {
            self.phase = Phase::Done;
        } else {
            self.depth -= 1;
            self.expect = Expect::EntryClose;
        }
    }

    fn on_token(&mut self, tok: &[u8]) -> io::Result<()> {
        self.phase = Phase::Len { have: 0 };
        let expected = |want: &str| {
            bad_archive(format!(
                "expected tag '{want}', got '{}'",
                String::from_utf8_lossy(tok)
            ))
        };
        self.expect = match (self.expect, tok) {
            (Expect::Magic, NAR_MAGIC) => Expect::Open,
            (Expect::Magic, _) => return Err(bad_archive("input doesn't look like a Nix archive")),
            (Expect::Open, b"(") => Expect::TypeKw,
            (Expect::Open, _) => return Err(expected("(")),
            (Expect::TypeKw, b"type") => Expect::TypeVal,
            (Expect::TypeKw, _) => return Err(expected("type")),
            (Expect::TypeVal, b"regular") => Expect::RegularTag,
            (Expect::TypeVal, b"symlink") => Expect::TargetKw,
            (Expect::TypeVal, b"directory") => Expect::DirTag,
            (Expect::TypeVal, _) => {
                return Err(bad_archive(format!(
                    "unknown file type '{}'",
                    String::from_utf8_lossy(tok)
                )));
            }
            (Expect::RegularTag, b"executable") => Expect::ExecutableValue,
            (Expect::RegularTag | Expect::ContentsKw, b"contents") => Expect::Contents,
            (Expect::RegularTag | Expect::ContentsKw, _) => return Err(expected("contents")),
            (Expect::ExecutableValue, b"") => Expect::ContentsKw,
            (Expect::ExecutableValue, _) => {
                return Err(bad_archive("executable marker has non-empty value"));
            }
            (Expect::Close, b")") => {
                self.close_node();
                return Ok(());
            }
            (Expect::Close, _) => return Err(expected(")")),
            (Expect::TargetKw, b"target") => Expect::Target,
            (Expect::TargetKw, _) => return Err(expected("target")),
            (Expect::DirTag, b")") => {
                self.close_node();
                return Ok(());
            }
            (Expect::DirTag, b"entry") => Expect::EntryOpen,
            (Expect::DirTag, _) => return Err(expected("entry' or ')")),
            (Expect::EntryOpen, b"(") => Expect::NameKw,
            (Expect::EntryOpen, _) => return Err(expected("(")),
            (Expect::NameKw, b"name") => Expect::Name,
            (Expect::NameKw, _) => return Err(expected("name")),
            (Expect::NodeKw, b"node") => {
                if self.depth + 1 >= NAR_MAX_DEPTH {
                    return Err(bad_archive(format!(
                        "NAR directory nesting exceeds maximum depth of {NAR_MAX_DEPTH}"
                    )));
                }
                self.depth += 1;
                Expect::Open
            }
            (Expect::NodeKw, _) => return Err(expected("node")),
            (Expect::EntryClose, b")") => Expect::DirTag,
            (Expect::EntryClose, _) => return Err(expected(")")),
            // Opaque strings never reach here.
            (Expect::Contents | Expect::Target | Expect::Name, _) => {
                return Err(bad_archive("internal NAR scanner state error"));
            }
        };
        Ok(())
    }
}

/// A raw NAR read directly from a stream: yields the archive's bytes
/// unchanged and then end of file, never reading past the archive.
#[derive(Debug)]
pub struct NarSource<R> {
    inner: R,
    scanner: NarScanner,
    max_size: u64,
    read: u64,
}

impl<R: AsyncRead + Unpin> NarSource<R> {
    /// Archives larger than `max_size` bytes are rejected.
    pub fn new(inner: R, max_size: u64) -> Self {
        Self {
            inner,
            scanner: NarScanner::new(),
            max_size,
            read: 0,
        }
    }

    /// Whether the end of the archive has been reached.
    pub fn is_finished(&self) -> bool {
        self.scanner.is_done()
    }

    /// Bytes of the archive read so far.
    pub fn bytes_read(&self) -> u64 {
        self.read
    }

    /// Skip to the end of the archive.
    pub async fn drain(&mut self) -> io::Result<u64> {
        tokio::io::copy(self, &mut tokio::io::sink()).await
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for NarSource<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let limit = this.scanner.max_chunk();
        if limit == 0 || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let n = ready!(poll_read_limited(&mut this.inner, cx, buf, limit))?;
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        this.read += n as u64;
        let res = if this.read > this.max_size {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("NAR exceeds the limit of {} bytes", this.max_size),
            ))
        } else {
            this.scanner.feed(&buf.filled()[before..before + n])
        };
        if let Err(e) = res {
            // Errors must not report bytes read.
            buf.set_filled(before);
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(()))
    }
}

/// Read a complete raw NAR into memory, at most `max_size` bytes.
pub async fn read_raw_nar<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    max_size: u64,
) -> Result<Vec<u8>> {
    let mut src = NarSource::new(r, max_size);
    let mut out = Vec::new();
    src.read_to_end(&mut out).await?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::primitives;

    fn s(out: &mut Vec<u8>, x: &[u8]) {
        primitives::write_bytes(out, x).unwrap();
    }

    /// A small NAR: a directory with a file, an executable and a symlink.
    fn sample_nar() -> Vec<u8> {
        let mut v = Vec::new();
        for t in ["nix-archive-1", "(", "type", "directory"] {
            s(&mut v, t.as_bytes());
        }
        for t in ["entry", "(", "name", "a", "node", "(", "type", "regular"] {
            s(&mut v, t.as_bytes());
        }
        for t in ["contents", "hello", ")", ")"] {
            s(&mut v, t.as_bytes());
        }
        for t in ["entry", "(", "name", "b", "node", "(", "type", "regular"] {
            s(&mut v, t.as_bytes());
        }
        for t in ["executable", "", "contents", "#!x", ")", ")"] {
            s(&mut v, t.as_bytes());
        }
        for t in [
            "entry", "(", "name", "c", "node", "(", "type", "symlink", "target", "a", ")", ")",
        ] {
            s(&mut v, t.as_bytes());
        }
        s(&mut v, b")");
        v
    }

    #[tokio::test]
    async fn nar_boundary() {
        let nar = sample_nar();
        let mut stream = nar.clone();
        stream.extend_from_slice(b"trailing");
        let mut r = stream.as_slice();
        let got = read_raw_nar(&mut r, 1 << 20).await.unwrap();
        assert_eq!(got, nar);
        assert_eq!(r, b"trailing");
        // Byte by byte through the scanner.
        let mut sc = NarScanner::new();
        for b in &nar {
            assert!(!sc.is_done());
            sc.feed(std::slice::from_ref(b)).unwrap();
        }
        assert!(sc.is_done());
        // Every truncation fails.
        for len in 0..nar.len() {
            assert!(read_raw_nar(&mut &nar[..len], 1 << 20).await.is_err());
        }
        // Size limit.
        assert!(read_raw_nar(&mut nar.as_slice(), 64).await.is_err());
    }

    #[tokio::test]
    async fn nar_rejects_garbage() {
        let mut v = Vec::new();
        s(&mut v, b"nix-archive-2");
        assert!(read_raw_nar(&mut v.as_slice(), 1 << 20).await.is_err());
        let mut v = Vec::new();
        for t in ["nix-archive-1", "(", "type", "regular", "executable", "x"] {
            s(&mut v, t.as_bytes());
        }
        assert!(read_raw_nar(&mut v.as_slice(), 1 << 20).await.is_err());
        // Depth limit.
        let mut v = Vec::new();
        for t in ["nix-archive-1", "(", "type", "directory"] {
            s(&mut v, t.as_bytes());
        }
        for _ in 0..70 {
            for t in ["entry", "(", "name", "a", "node", "(", "type", "directory"] {
                s(&mut v, t.as_bytes());
            }
        }
        let err = read_raw_nar(&mut v.as_slice(), 1 << 20).await.unwrap_err();
        assert!(err.to_string().contains("depth"), "{err}");
    }

    #[tokio::test]
    async fn framed_source() {
        let mut v = Vec::new();
        primitives::write_framed(&mut v, b"hello world", 3).unwrap();
        v.extend_from_slice(b"next");
        let mut r = v.as_slice();
        let mut fs = FramedSource::new(&mut r, 1 << 20);
        let mut out = Vec::new();
        fs.read_to_end(&mut out).await.unwrap();
        assert!(fs.is_finished());
        assert_eq!(out, b"hello world");
        assert_eq!(r, b"next");

        let mut w = Vec::new();
        write_framed(&mut w, b"abcdefg", 2).await.unwrap();
        let mut fs = FramedSource::new(w.as_slice(), 4);
        assert_eq!(fs.drain().await.unwrap(), 7);
        // Frame above the limit.
        let mut fs = FramedSource::new(w.as_slice(), 1);
        assert!(fs.drain().await.is_err());
    }

    #[tokio::test]
    async fn shaped() {
        let mut v = Vec::new();
        primitives::write_strings(&mut v, ["a", "bcdefghij"]).unwrap();
        primitives::write_u64(&mut v, 7).unwrap();
        let mut r = v.as_slice();
        let mut out = Vec::new();
        const S: Shape = Shape::Tuple(&[shapes::STRS, Shape::U64]);
        read_shaped(&mut r, &S, ReadLimits::default(), &mut out)
            .await
            .unwrap();
        assert_eq!(out, v);
        assert!(r.is_empty());
        let small = ReadLimits {
            max_string: 4,
            max_total: 1 << 20,
        };
        assert!(matches!(
            read_shaped(&mut v.as_slice(), &S, small, &mut Vec::new()).await,
            Err(WireError::StringTooLong { .. })
        ));
        let tiny = ReadLimits {
            max_string: 100,
            max_total: 20,
        };
        assert!(matches!(
            read_shaped(&mut v.as_slice(), &S, tiny, &mut Vec::new()).await,
            Err(WireError::ValueTooLarge { .. })
        ));
        // A huge count with no data is a clean truncation.
        let mut h = Vec::new();
        primitives::write_u64(&mut h, u64::MAX).unwrap();
        assert!(matches!(
            read_shaped(
                &mut h.as_slice(),
                &shapes::STRS,
                ReadLimits::default(),
                &mut out
            )
            .await,
            Err(WireError::Truncated)
        ));
    }
}
