//! NAR serialisation from a dirfd walk, with taps.
//!
//! - [`DumpReader`]: the NAR of a filesystem tree as a pull stream
//!   ([`Read`]), byte-identical to [`crate::dump_path`] (upstream
//!   `dumpPath`, `nix:src/libutil/archive.cc`), but walking with dirfds:
//!   every entry is opened relative to its parent's descriptor, never
//!   following a symlink (`O_NOFOLLOW`), so a tree that is being replaced
//!   under us cannot redirect the walk outside it. Optionally it refuses any
//!   entry that is not in canonical store form (mode 0444/0555, mtime 1).
//! - [`NarTap`]: something that sees NAR bytes as they stream past (a
//!   reference scanner, a masked hash, ...); [`TapReader`] tees a reader
//!   into one.
//! - [`AnyHasher`]: an incremental hash of any algorithm Nix knows (upstream
//!   `HashSink`).

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use ekabuild_core::hash::{Hash, HashAlgo};
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, fstat, openat, readlinkat, statat};

use crate::wire::{padding_len, write_strings};
use crate::{NAR_MAGIC, NAR_MAX_DEPTH, NarError};

/// Sees the bytes of a NAR stream, in order (upstream: a `Sink` in a
/// `TeeSink`).
pub trait NarTap {
    /// The next bytes of the stream.
    fn tap(&mut self, data: &[u8]);
}

impl<T: NarTap + ?Sized> NarTap for &mut T {
    fn tap(&mut self, data: &[u8]) {
        (**self).tap(data);
    }
}

impl NarTap for Vec<u8> {
    fn tap(&mut self, data: &[u8]) {
        self.extend_from_slice(data);
    }
}

/// Feeds every tap in turn.
impl<A: NarTap, B: NarTap> NarTap for (A, B) {
    fn tap(&mut self, data: &[u8]) {
        self.0.tap(data);
        self.1.tap(data);
    }
}

impl<T: NarTap> NarTap for Option<T> {
    fn tap(&mut self, data: &[u8]) {
        if let Some(t) = self {
            t.tap(data);
        }
    }
}

/// A reader that shows every byte it returns to a [`NarTap`].
#[derive(Debug)]
pub struct TapReader<R, T> {
    inner: R,
    tap: T,
}

impl<R, T> TapReader<R, T> {
    pub fn new(inner: R, tap: T) -> Self {
        Self { inner, tap }
    }

    /// The reader and the tap.
    pub fn into_parts(self) -> (R, T) {
        (self.inner, self.tap)
    }

    pub fn tap_mut(&mut self) -> &mut T {
        &mut self.tap
    }
}

impl<R: Read, T: NarTap> Read for TapReader<R, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.tap.tap(&buf[..n]);
        Ok(n)
    }
}

/// An incremental hash of any [`HashAlgo`] (upstream `HashSink`).
#[derive(Clone)]
pub enum AnyHasher {
    Md5(md5::Md5),
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Sha512(sha2::Sha512),
    Blake3(Box<blake3::Hasher>),
}

impl std::fmt::Debug for AnyHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AnyHasher({})", self.algo())
    }
}

impl AnyHasher {
    pub fn new(algo: HashAlgo) -> Self {
        use sha2::Digest as _;
        match algo {
            HashAlgo::Md5 => Self::Md5(md5::Md5::new()),
            HashAlgo::Sha1 => Self::Sha1(sha1::Sha1::new()),
            HashAlgo::Sha256 => Self::Sha256(sha2::Sha256::new()),
            HashAlgo::Sha512 => Self::Sha512(sha2::Sha512::new()),
            HashAlgo::Blake3 => Self::Blake3(Box::default()),
        }
    }

    pub fn algo(&self) -> HashAlgo {
        match self {
            Self::Md5(_) => HashAlgo::Md5,
            Self::Sha1(_) => HashAlgo::Sha1,
            Self::Sha256(_) => HashAlgo::Sha256,
            Self::Sha512(_) => HashAlgo::Sha512,
            Self::Blake3(_) => HashAlgo::Blake3,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        use sha2::Digest as _;
        match self {
            Self::Md5(h) => h.update(data),
            Self::Sha1(h) => h.update(data),
            Self::Sha256(h) => h.update(data),
            Self::Sha512(h) => h.update(data),
            Self::Blake3(h) => {
                h.update(data);
            }
        }
    }

    pub fn finish(self) -> Hash {
        use sha2::Digest as _;
        let algo = self.algo();
        let digest: Vec<u8> = match self {
            Self::Md5(h) => h.finalize().to_vec(),
            Self::Sha1(h) => h.finalize().to_vec(),
            Self::Sha256(h) => h.finalize().to_vec(),
            Self::Sha512(h) => h.finalize().to_vec(),
            Self::Blake3(h) => h.finalize().as_bytes().to_vec(),
        };
        match Hash::from_digest(algo, &digest) {
            Some(h) => h,
            // Every algorithm produces `algo.size()` bytes.
            None => unreachable!("digest of the wrong length"),
        }
    }
}

impl NarTap for AnyHasher {
    fn tap(&mut self, data: &[u8]) {
        self.update(data);
    }
}

/// Options for [`DumpReader`].
#[derive(Debug, Clone, Copy, Default)]
pub struct DumpOptions {
    /// Fail on any entry not in canonical store form: regular files mode
    /// 0444 or 0555, directories 0555, mtime 1 on everything (symlinks
    /// included), no other permission bits.
    pub require_canonical: bool,
}

/// One open directory of the walk.
#[derive(Debug)]
struct Frame {
    fd: OwnedFd,
    /// Entry names, sorted bytewise.
    names: Vec<Vec<u8>>,
    next: usize,
    depth: usize,
    /// Path relative to the root, for error messages.
    rel: Vec<u8>,
}

/// The regular file whose contents are being emitted.
#[derive(Debug)]
struct OpenFile {
    file: File,
    size: u64,
    left: u64,
    rel: Vec<u8>,
}

#[derive(Debug)]
enum Root {
    /// Not started: the parent dirfd (owned dup) and the root's name.
    Pending {
        parent: OwnedFd,
        name: Vec<u8>,
        /// The magic was emitted (separately, so that an error opening
        /// the root reaches the consumer as itself, not as a bad magic).
        magic_done: bool,
    },
    Started,
}

/// The NAR serialisation of a filesystem tree, as a [`Read`] stream. See
/// the [module docs](self).
///
/// The output is byte-identical to `nix-store --dump` (entries sorted
/// bytewise, a regular file is executable iff its owner-execute bit is set,
/// symlinks never followed, any other file type an error). Errors from the
/// walk are returned as `io::Error`s wrapping a [`NarError`] (recover it
/// with [`NarError::from_io`]).
#[derive(Debug)]
pub struct DumpReader {
    opts: DumpOptions,
    root: Root,
    /// Display name of the root, for error messages.
    root_display: String,
    stack: Vec<Frame>,
    file: Option<OpenFile>,
    out: Vec<u8>,
    pos: usize,
    done: bool,
    failed: bool,
}

const CHUNK: usize = 256 * 1024;

fn dump_err(rel: &[u8], root: &str, e: impl Into<NarError>) -> NarError {
    let mut p = root.to_owned();
    if !rel.is_empty() {
        p.push('/');
        p.push_str(&String::from_utf8_lossy(rel));
    }
    NarError::Dump {
        path: p.into(),
        source: Box::new(e.into()),
    }
}

fn join(parent: &[u8], name: &[u8]) -> Vec<u8> {
    let mut v = parent.to_vec();
    if !v.is_empty() {
        v.push(b'/');
    }
    v.extend_from_slice(name);
    v
}

fn not_canonical(what: &str) -> io::Error {
    io::Error::other(format!("not in canonical store form: {what}"))
}

impl DumpReader {
    /// Dumps the entry `name` of directory `parent`. `parent` is duplicated;
    /// nothing is opened until the first read.
    pub fn new(parent: BorrowedFd<'_>, name: &[u8], opts: DumpOptions) -> io::Result<Self> {
        let parent = parent.try_clone_to_owned()?;
        Ok(Self {
            opts,
            root: Root::Pending {
                parent,
                name: name.to_vec(),
                magic_done: false,
            },
            root_display: String::from_utf8_lossy(name).into_owned(),
            stack: Vec::new(),
            file: None,
            out: Vec::with_capacity(CHUNK),
            pos: 0,
            done: false,
            failed: false,
        })
    }

    /// Dumps the filesystem object at `path` (its last component is not
    /// followed if it is a symlink).
    pub fn open(path: &std::path::Path, opts: DumpOptions) -> io::Result<Self> {
        use std::os::unix::ffi::OsStrExt;
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => std::path::Path::new("."),
        };
        let pfd = openat(
            rustix::fs::CWD,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let mut r = Self::new(pfd.as_fd(), name.as_bytes(), opts)?;
        r.root_display = path.display().to_string();
        Ok(r)
    }

    fn emit(&mut self, tokens: &[&[u8]]) {
        // Writing into a Vec cannot fail.
        let _ = write_strings(&mut self.out, tokens);
    }

    fn check_mode(&self, st: &rustix::fs::Stat, kind: FileType, rel: &[u8]) -> io::Result<()> {
        if !self.opts.require_canonical {
            return Ok(());
        }
        let what = || {
            if rel.is_empty() {
                self.root_display.clone()
            } else {
                String::from_utf8_lossy(rel).into_owned()
            }
        };
        if st.st_mtime != 1 {
            return Err(not_canonical(&format!(
                "{} has mtime {}",
                what(),
                st.st_mtime
            )));
        }
        let perm = st.st_mode & 0o7777;
        let ok = match kind {
            FileType::RegularFile => perm == 0o444 || perm == 0o555,
            FileType::Directory => perm == 0o555,
            _ => true,
        };
        if !ok {
            return Err(not_canonical(&format!("{} has mode {perm:o}", what())));
        }
        Ok(())
    }

    /// Emits the start of the node `name` in `parent` (at `depth`, path
    /// `rel`): a whole symlink, a regular file's header (then its contents
    /// stream), or a directory's header (then its entries).
    fn start_node(
        &mut self,
        parent: BorrowedFd<'_>,
        name: &[u8],
        depth: usize,
        rel: Vec<u8>,
    ) -> Result<(), NarError> {
        let root = self.root_display.clone();
        let err = |e: io::Error| dump_err(&rel, &root, NarError::Io(e));
        if depth >= NAR_MAX_DEPTH {
            return Err(NarError::DumpTooDeep(dump_path_display(&root, &rel).into()));
        }
        let st = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| err(e.into()))?;
        let kind = FileType::from_raw_mode(st.st_mode);
        match kind {
            FileType::RegularFile => {
                let fd = openat(
                    parent,
                    name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY,
                    Mode::empty(),
                )
                .map_err(|e| err(e.into()))?;
                // Like upstream `readFile`, the size comes from `fstat` on
                // the open file.
                let st = fstat(&fd).map_err(|e| err(e.into()))?;
                if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                    return Err(err(io::Error::other("file changed type during the dump")));
                }
                self.check_mode(&st, kind, &rel).map_err(err)?;
                let size = st.st_size as u64;
                let executable = st.st_mode & 0o100 != 0;
                if executable {
                    self.emit(&[b"(", b"type", b"regular", b"executable", b"", b"contents"]);
                } else {
                    self.emit(&[b"(", b"type", b"regular", b"contents"]);
                }
                self.out.extend_from_slice(&size.to_le_bytes());
                self.file = Some(OpenFile {
                    file: File::from(fd),
                    size,
                    left: size,
                    rel,
                });
                Ok(())
            }
            FileType::Symlink => {
                self.check_mode(&st, kind, &rel).map_err(err)?;
                let target = readlinkat(parent, name, Vec::new()).map_err(|e| err(e.into()))?;
                self.emit(&[
                    b"(",
                    b"type",
                    b"symlink",
                    b"target",
                    target.as_bytes(),
                    b")",
                ]);
                self.after_node();
                Ok(())
            }
            FileType::Directory => {
                let fd = openat(
                    parent,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| err(e.into()))?;
                let st = fstat(&fd).map_err(|e| err(e.into()))?;
                self.check_mode(&st, kind, &rel).map_err(err)?;
                let mut names = Vec::new();
                for entry in Dir::read_from(&fd).map_err(|e| err(e.into()))? {
                    let entry = entry.map_err(|e| err(e.into()))?;
                    let n = entry.file_name().to_bytes();
                    if n != b"." && n != b".." {
                        names.push(n.to_vec());
                    }
                }
                names.sort_unstable();
                self.emit(&[b"(", b"type", b"directory"]);
                self.stack.push(Frame {
                    fd,
                    names,
                    next: 0,
                    depth,
                    rel,
                });
                Ok(())
            }
            _ => Err(NarError::UnsupportedFileType(
                dump_path_display(&root, &rel).into(),
            )),
        }
    }

    /// A node is complete: close its entry, or finish the NAR at the root.
    fn after_node(&mut self) {
        if self.stack.is_empty() {
            self.done = true;
        } else {
            self.emit(&[b")"]);
        }
    }

    /// Produces more output into `self.out`.
    fn fill(&mut self) -> Result<(), NarError> {
        while self.out.len() == self.pos && !self.done {
            self.out.clear();
            self.pos = 0;
            if let Some(f) = &mut self.file {
                if f.left > 0 {
                    let want = CHUNK.min(usize::try_from(f.left).unwrap_or(CHUNK));
                    self.out.resize(want, 0);
                    let n = loop {
                        match f.file.read(&mut self.out[..want]) {
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            r => break r,
                        }
                    };
                    let n = match n {
                        Ok(0) => {
                            let (rel, size) = (f.rel.clone(), f.size);
                            self.out.clear();
                            return Err(dump_err(
                                &rel,
                                &self.root_display,
                                NarError::SizeMismatch { expected: size },
                            ));
                        }
                        Ok(n) => n,
                        Err(e) => {
                            let rel = f.rel.clone();
                            self.out.clear();
                            return Err(dump_err(&rel, &self.root_display, NarError::Io(e)));
                        }
                    };
                    self.out.truncate(n);
                    f.left -= n as u64;
                    continue;
                }
                let size = f.size;
                self.file = None;
                self.out.resize(padding_len(size), 0);
                self.emit(&[b")"]);
                self.after_node();
                continue;
            }
            match std::mem::replace(&mut self.root, Root::Started) {
                Root::Pending {
                    parent,
                    name,
                    magic_done: false,
                } => {
                    self.emit(&[NAR_MAGIC]);
                    self.root = Root::Pending {
                        parent,
                        name,
                        magic_done: true,
                    };
                    continue;
                }
                Root::Pending { parent, name, .. } => {
                    self.start_node(parent.as_fd(), &name, 0, Vec::new())?;
                    continue;
                }
                Root::Started => {}
            }
            let Some(top) = self.stack.last_mut() else {
                // Only reachable after `done`.
                break;
            };
            if top.next < top.names.len() {
                let name = std::mem::take(&mut top.names[top.next]);
                top.next += 1;
                let depth = top.depth + 1;
                let rel = join(&top.rel, &name);
                let fd = top.fd.try_clone().map_err(NarError::Io)?;
                self.emit(&[b"entry", b"(", b"name", &name, b"node"]);
                self.start_node(fd.as_fd(), &name, depth, rel)?;
            } else {
                self.stack.pop();
                self.emit(&[b")"]);
                self.after_node();
            }
        }
        Ok(())
    }
}

fn dump_path_display(root: &str, rel: &[u8]) -> String {
    if rel.is_empty() {
        root.to_owned()
    } else {
        format!("{root}/{}", String::from_utf8_lossy(rel))
    }
}

impl Read for DumpReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.failed {
            return Err(NarError::Poisoned.into_io());
        }
        if self.pos == self.out.len()
            && let Err(e) = self.fill()
        {
            self.failed = true;
            return Err(e.into_io());
        }
        let n = buf.len().min(self.out.len() - self.pos);
        buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Feeds the NAR of the entry `name` of `parent` to `tap`; returns its
/// size.
pub fn dump_to_tap<T: NarTap>(
    parent: BorrowedFd<'_>,
    name: &[u8],
    opts: DumpOptions,
    mut tap: T,
) -> Result<u64, NarError> {
    let mut r = DumpReader::new(parent, name, opts)?;
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf).map_err(NarError::from_io)?;
        if n == 0 {
            return Ok(total);
        }
        tap.tap(&buf[..n]);
        total += n as u64;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn dump_both(path: &std::path::Path) -> (Vec<u8>, Vec<u8>) {
        let a = crate::dump_path(path, Vec::new()).unwrap();
        let mut b = Vec::new();
        DumpReader::open(path, DumpOptions::default())
            .unwrap()
            .read_to_end(&mut b)
            .unwrap();
        (a, b)
    }

    #[test]
    fn matches_dump_path() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("root");
        std::fs::create_dir_all(r.join("a/b/c")).unwrap();
        std::fs::write(r.join("a/f"), b"hello").unwrap();
        std::fs::write(r.join("a/b/c/big"), vec![7u8; 600_001]).unwrap();
        std::fs::write(r.join("x"), b"").unwrap();
        std::fs::set_permissions(r.join("x"), std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink("../nowhere", r.join("a/l")).unwrap();
        std::fs::create_dir(r.join("empty")).unwrap();
        let (a, b) = dump_both(&r);
        assert_eq!(a, b);
        // A single file and a symlink at the root.
        let (a, b) = dump_both(&r.join("a/f"));
        assert_eq!(a, b);
        let (a, b) = dump_both(&r.join("a/l"));
        assert_eq!(a, b);
    }

    #[test]
    fn small_reads_and_tap() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("root");
        std::fs::create_dir_all(r.join("d")).unwrap();
        std::fs::write(r.join("d/f"), vec![1u8; 1000]).unwrap();
        let want = crate::dump_path(&r, Vec::new()).unwrap();
        let mut tr = TapReader::new(
            DumpReader::open(&r, DumpOptions::default()).unwrap(),
            Vec::new(),
        );
        let mut got = Vec::new();
        let mut buf = [0u8; 3];
        loop {
            let n = tr.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, want);
        assert_eq!(tr.into_parts().1, want);
    }

    #[test]
    fn require_canonical() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("f");
        std::fs::write(&r, b"x").unwrap();
        let mut out = Vec::new();
        let e = DumpReader::open(
            &r,
            DumpOptions {
                require_canonical: true,
            },
        )
        .unwrap()
        .read_to_end(&mut out)
        .unwrap_err();
        assert!(e.to_string().contains("canonical"), "{e}");
    }

    #[test]
    fn hashers() {
        for (algo, want) in [
            (HashAlgo::Md5, Hash::compute(HashAlgo::Md5, b"abc")),
            (HashAlgo::Sha1, Hash::compute(HashAlgo::Sha1, b"abc")),
            (HashAlgo::Sha256, Hash::compute(HashAlgo::Sha256, b"abc")),
            (HashAlgo::Sha512, Hash::compute(HashAlgo::Sha512, b"abc")),
            (HashAlgo::Blake3, Hash::compute(HashAlgo::Blake3, b"abc")),
        ] {
            let mut h = AnyHasher::new(algo);
            h.tap(b"a");
            h.tap(b"bc");
            assert_eq!(h.finish(), want);
        }
    }
}
