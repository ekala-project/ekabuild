use std::fmt;
use std::path::PathBuf;

/// Why an entry name is invalid (upstream `BadFilename::Problem`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidName {
    Empty,
    Dot,
    DotDot,
    Slash,
    Nul,
}

impl InvalidName {
    /// Check a name the way upstream `BadFilename::whyInvalid` does. The length
    /// limit is enforced separately, when reading the string.
    pub(crate) fn check(name: &[u8]) -> Option<Self> {
        if name.is_empty() {
            Some(Self::Empty)
        } else if name == b"." {
            Some(Self::Dot)
        } else if name == b".." {
            Some(Self::DotDot)
        } else if name.contains(&b'/') {
            Some(Self::Slash)
        } else if name.contains(&0) {
            Some(Self::Nul)
        } else {
            None
        }
    }
}

impl fmt::Display for InvalidName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Upstream `BadFilename::describe`.
        f.write_str(match self {
            Self::Empty => "cannot be empty",
            Self::Dot => "cannot be '.'",
            Self::DotDot => "cannot be '..'",
            Self::Slash => "cannot contain '/'",
            Self::Nul => "cannot contain a NUL byte",
        })
    }
}

/// Bytes shown lossily in error messages.
#[derive(Clone, PartialEq, Eq)]
pub struct Lossy(pub Vec<u8>);

impl fmt::Display for Lossy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(&self.0))
    }
}

impl fmt::Debug for Lossy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", String::from_utf8_lossy(&self.0))
    }
}

/// Errors from parsing, writing or dumping a NAR.
///
/// Parse errors carry upstream's `bad archive: …` wording where one exists.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NarError {
    /// The input ended early (upstream `EndOfFile`).
    #[error("unexpected end of NAR")]
    Truncated,
    #[error("I/O error: {0}")]
    Io(#[source] std::io::Error),
    #[error("bad archive: input doesn't look like a Nix archive")]
    NotNar,
    #[error("bad archive: expected tag '{expected}', got '{got}'")]
    UnexpectedTag { expected: &'static str, got: Lossy },
    #[error("bad archive: unknown file type '{0}'")]
    UnknownType(Lossy),
    /// A string exceeded its token-specific cap.
    #[error("string is too long")]
    StringTooLong,
    #[error("non-zero padding")]
    NonZeroPadding,
    #[error("bad archive: NAR contains invalid file name '{name}': {problem}")]
    InvalidName { name: Lossy, problem: InvalidName },
    #[error("bad archive: NAR directory is not sorted")]
    NotSorted,
    #[error("bad archive: NAR contains invalid symlink target")]
    InvalidSymlinkTarget,
    #[error(
        "bad archive: NAR directory nesting exceeds maximum depth of {}",
        crate::NAR_MAX_DEPTH
    )]
    TooDeep,
    /// The reader was used again after returning an error.
    #[error("NAR reader used after an error")]
    Poisoned,
    /// The writer was called in a state where the operation is not allowed
    /// (e.g. an entry outside a directory, or after the root was finished).
    #[error("NAR writer misuse: {0}")]
    WriterState(&'static str),
    /// A regular file's contents did not match the size announced for it.
    #[error("file contents size mismatch: expected {expected} bytes")]
    SizeMismatch { expected: u64 },
    #[error("file '{}' has an unsupported type", .0.display())]
    UnsupportedFileType(PathBuf),
    #[error("path '{}' exceeds maximum NAR directory depth of {}", .0.display(), crate::NAR_MAX_DEPTH)]
    DumpTooDeep(PathBuf),
    #[error("dumping '{}': {source}", path.display())]
    Dump {
        path: PathBuf,
        #[source]
        source: Box<NarError>,
    },
}

impl NarError {
    /// Convert an I/O error, recovering a [`NarError`] that was smuggled
    /// through an `io::Error` and mapping EOF to [`NarError::Truncated`].
    pub fn from_io(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            return Self::Truncated;
        }
        if e.get_ref().is_some_and(|inner| inner.is::<NarError>()) {
            if let Some(inner) = e.into_inner() {
                return match inner.downcast::<NarError>() {
                    Ok(nar) => *nar,
                    Err(other) => Self::Io(std::io::Error::other(other)),
                };
            }
            return Self::Io(std::io::Error::other("unknown error"));
        }
        Self::Io(e)
    }

    pub(crate) fn into_io(self) -> std::io::Error {
        match self {
            Self::Io(e) => e,
            Self::Truncated => std::io::ErrorKind::UnexpectedEof.into(),
            other => std::io::Error::other(other),
        }
    }
}

impl From<std::io::Error> for NarError {
    fn from(e: std::io::Error) -> Self {
        Self::from_io(e)
    }
}
