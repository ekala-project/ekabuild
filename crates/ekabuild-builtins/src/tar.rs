//! A small tar reader and extractor (the `tar` crate is not cached).
//!
//! Reads ustar, old GNU and POSIX pax archives: GNU long names (`L`, `K`),
//! pax extended headers (`x`, `g`; `path`, `linkpath`, `size`), base-256
//! sizes. The archive may be compressed with gzip, bzip2, xz or zstd
//! (sniffed from the magic bytes, as libarchive's `support_filter_all`).
//!
//! [`extract`] mirrors upstream `unpackTarfile`
//! (`nix:src/libutil/tarfile.cc`, `extract_archive`) with libarchive's
//! `ARCHIVE_EXTRACT_SECURE_SYMLINKS | ARCHIVE_EXTRACT_SECURE_NODOTDOT`:
//!
//! - leading `/` are stripped (`relative_path()`), `.` components dropped;
//! - a `..` component is an error;
//! - extracting *through* an existing symlink is an error;
//! - an existing entry is replaced (a directory is kept for a directory);
//! - directories get at least `0500`; ownership is never restored.
//!
//! Divergences, none observable after output canonicalisation except the
//! formats: zip archives and the rarer compression filters (lzma, lzip,
//! lz4, compress, …) are not supported; mtimes are not restored; device
//! nodes and FIFOs are refused; only the permission bits `0777` are kept
//! (libarchive also drops set-id bits without `ARCHIVE_EXTRACT_PERM`).

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use ekabuild_subst::Compression;

use crate::error::{Error, hl, hl_path};

const BLOCK: usize = 512;

/// The kind of a tar member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
    Symlink(Vec<u8>),
    Hardlink(Vec<u8>),
    /// Character or block device, or FIFO (typeflag `3`, `4`, `6`).
    Special(u8),
}

/// One member's header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub path: Vec<u8>,
    pub kind: Kind,
    pub mode: u32,
    pub size: u64,
}

/// A tar error.
#[derive(Debug)]
pub enum TarError {
    Io(io::Error),
    Format(String),
}

impl std::fmt::Display for TarError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Format(m) => f.write_str(m),
        }
    }
}

impl From<io::Error> for TarError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn format_err(m: impl Into<String>) -> TarError {
    TarError::Format(m.into())
}

/// Pull-reader over a tar stream.
#[derive(Debug)]
pub struct TarReader<R> {
    inner: R,
    /// Bytes of the current member's data (plus padding) not yet consumed.
    remaining: u64,
    padding: u64,
    global: BTreeMap<String, Vec<u8>>,
    done: bool,
}

impl<R: Read> TarReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            remaining: 0,
            padding: 0,
            global: BTreeMap::new(),
            done: false,
        }
    }

    /// The current member's data; reading past it returns EOF.
    pub fn data(&mut self) -> Data<'_, R> {
        Data { tar: self }
    }

    fn skip_rest(&mut self) -> io::Result<()> {
        let n = self.remaining + self.padding;
        let copied = io::copy(&mut (&mut self.inner).take(n), &mut io::sink())?;
        if copied != n {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.remaining = 0;
        self.padding = 0;
        Ok(())
    }

    /// Read one block; `None` at a clean EOF.
    fn block(&mut self) -> io::Result<Option<[u8; BLOCK]>> {
        let mut b = [0u8; BLOCK];
        let mut got = 0;
        while got < BLOCK {
            match self.inner.read(&mut b[got..]) {
                Ok(0) if got == 0 => return Ok(None),
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(Some(b))
    }

    fn read_member_data(&mut self, size: u64) -> Result<Vec<u8>, TarError> {
        if size > 1 << 24 {
            return Err(format_err("extended header too large"));
        }
        let mut v = Vec::with_capacity(size as usize);
        (&mut self.inner).take(size).read_to_end(&mut v)?;
        if v.len() as u64 != size {
            return Err(TarError::Io(io::ErrorKind::UnexpectedEof.into()));
        }
        let pad = padding(size);
        io::copy(&mut (&mut self.inner).take(pad), &mut io::sink())?;
        Ok(v)
    }

    /// The next member, or `None` at the end of the archive.
    pub fn next_header(&mut self) -> Result<Option<Header>, TarError> {
        if self.done {
            return Ok(None);
        }
        self.skip_rest()?;
        let mut long_name: Option<Vec<u8>> = None;
        let mut long_link: Option<Vec<u8>> = None;
        let mut pax: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        loop {
            let Some(b) = self.block()? else {
                self.done = true;
                return Ok(None);
            };
            if b.iter().all(|&x| x == 0) {
                self.done = true;
                return Ok(None);
            }
            check_checksum(&b)?;
            let typeflag = b[156];
            let size = parse_size(&b[124..136])?;
            match typeflag {
                b'L' => {
                    long_name = Some(trim_nul(&self.read_member_data(size)?).to_vec());
                    continue;
                }
                b'K' => {
                    long_link = Some(trim_nul(&self.read_member_data(size)?).to_vec());
                    continue;
                }
                b'x' => {
                    let d = self.read_member_data(size)?;
                    pax.extend(parse_pax(&d)?);
                    continue;
                }
                b'g' => {
                    let d = self.read_member_data(size)?;
                    self.global.extend(parse_pax(&d)?);
                    continue;
                }
                _ => {}
            }
            let attr = |k: &str| pax.get(k).or_else(|| self.global.get(k)).cloned();

            let ustar = &b[257..262] == b"ustar";
            let mut path = trim_nul(&b[0..100]).to_vec();
            if ustar && b[263..265] == *b"00" {
                // POSIX ustar: a prefix; GNU uses those bytes for times.
                let prefix = trim_nul(&b[345..500]);
                if !prefix.is_empty() {
                    let mut p = prefix.to_vec();
                    p.push(b'/');
                    p.extend_from_slice(&path);
                    path = p;
                }
            }
            if let Some(p) = long_name.take() {
                path = p;
            }
            if let Some(p) = attr("path") {
                path = p;
            }
            let mut link = trim_nul(&b[157..257]).to_vec();
            if let Some(l) = long_link.take() {
                link = l;
            }
            if let Some(l) = attr("linkpath") {
                link = l;
            }
            let size = match attr("size") {
                Some(s) => std::str::from_utf8(&s)
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| format_err("invalid pax size"))?,
                None => size,
            };
            let mode = parse_octal(&b[100..108]).unwrap_or(0o644) as u32;
            let kind = match typeflag {
                b'0' | 0 | b'7' => Kind::File,
                b'1' => Kind::Hardlink(link),
                b'2' => Kind::Symlink(link),
                b'5' => Kind::Directory,
                b'3' | b'4' | b'6' => Kind::Special(typeflag),
                // Unknown types are regular files (POSIX), except an old
                // regular file whose name ends in `/` is a directory.
                _ => Kind::File,
            };
            let kind = if kind == Kind::File && typeflag == 0 && path.ends_with(b"/") {
                Kind::Directory
            } else {
                kind
            };
            // Hard links, symlinks and directories carry no data.
            let data = match kind {
                Kind::File => size,
                _ => 0,
            };
            self.remaining = data;
            self.padding = padding(data);
            return Ok(Some(Header {
                path,
                kind,
                mode,
                size: data,
            }));
        }
    }
}

/// The data of the current member.
#[derive(Debug)]
pub struct Data<'a, R> {
    tar: &'a mut TarReader<R>,
}

impl<R: Read> Read for Data<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.tar.remaining == 0 {
            return Ok(0);
        }
        let max = buf
            .len()
            .min(self.tar.remaining.min(usize::MAX as u64) as usize);
        let n = self.tar.inner.read(&mut buf[..max])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.tar.remaining -= n as u64;
        Ok(n)
    }
}

fn padding(size: u64) -> u64 {
    (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64
}

fn trim_nul(b: &[u8]) -> &[u8] {
    match b.iter().position(|&x| x == 0) {
        Some(i) => &b[..i],
        None => b,
    }
}

fn parse_octal(f: &[u8]) -> Option<u64> {
    let s = trim_nul(f);
    let s: Vec<u8> = s.iter().copied().filter(|c| *c != b' ').collect();
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(std::str::from_utf8(&s).ok()?, 8).ok()
}

/// An octal size, or GNU base-256 (high bit of the first byte set).
fn parse_size(f: &[u8]) -> Result<u64, TarError> {
    if f[0] & 0x80 != 0 {
        if f[0] & 0x40 != 0 {
            return Err(format_err("negative size"));
        }
        let mut v: u64 = u64::from(f[0] & 0x3f);
        for &x in &f[1..] {
            v = v
                .checked_mul(256)
                .and_then(|v| v.checked_add(u64::from(x)))
                .ok_or_else(|| format_err("size too large"))?;
        }
        return Ok(v);
    }
    parse_octal(f).ok_or_else(|| format_err("invalid size field"))
}

fn check_checksum(b: &[u8; BLOCK]) -> Result<(), TarError> {
    let want = parse_octal(&b[148..156]).ok_or_else(|| format_err("invalid checksum field"))?;
    let unsigned: u64 = b
        .iter()
        .enumerate()
        .map(|(i, &x)| {
            if (148..156).contains(&i) {
                32
            } else {
                u64::from(x)
            }
        })
        .sum();
    let signed: i64 = b
        .iter()
        .enumerate()
        .map(|(i, &x)| {
            if (148..156).contains(&i) {
                32
            } else {
                i64::from(x as i8)
            }
        })
        .sum();
    if want == unsigned || want as i64 == signed {
        Ok(())
    } else {
        Err(format_err("damaged tar archive (bad header checksum)"))
    }
}

/// Pax records: `<len> <key>=<value>\n`.
fn parse_pax(mut d: &[u8]) -> Result<Vec<(String, Vec<u8>)>, TarError> {
    let bad = || format_err("invalid pax extended header");
    let mut out = Vec::new();
    while !d.is_empty() {
        if d.iter().all(|&x| x == 0) {
            break;
        }
        let sp = d.iter().position(|&x| x == b' ').ok_or_else(bad)?;
        let len: usize = std::str::from_utf8(&d[..sp])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(bad)?;
        if len <= sp + 1 || len > d.len() || d[len - 1] != b'\n' {
            return Err(bad());
        }
        let rec = &d[sp + 1..len - 1];
        let eq = rec.iter().position(|&x| x == b'=').ok_or_else(bad)?;
        let key = String::from_utf8_lossy(&rec[..eq]).into_owned();
        out.push((key, rec[eq + 1..].to_vec()));
        d = &d[len..];
    }
    Ok(out)
}

/// Sniff the compression of a (possibly) compressed tarball.
pub fn sniff(head: &[u8]) -> Compression {
    if head.starts_with(&[0x1f, 0x8b]) {
        Compression::Gzip
    } else if head.starts_with(b"BZh") {
        Compression::Bzip2
    } else if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        Compression::Xz
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Compression::Zstd
    } else {
        Compression::None
    }
}

/// A decompressing reader over a tarball, as `TarArchive` with all filters.
pub fn open_tarball<'a, R: Read + Send + 'a>(r: R) -> io::Result<Box<dyn Read + Send + 'a>> {
    let mut br = BufReader::new(r);
    let c = sniff(br.fill_buf()?);
    c.decoder(br).map_err(io::Error::other)
}

fn extract_error(msg: impl std::fmt::Display) -> Error {
    Error::new(format!("failed to extract archive ({})", hl(msg)))
}

/// The path of a member inside `dest`, or an error for `..`.
fn member_path(dest: &Path, name: &[u8]) -> Result<(PathBuf, PathBuf), Error> {
    let p = Path::new(std::ffi::OsStr::from_bytes(name));
    let mut rel = PathBuf::new();
    for c in p.components() {
        match c {
            Component::RootDir | Component::Prefix(_) | Component::CurDir => {}
            Component::ParentDir => return Err(extract_error("Path contains '..'")),
            Component::Normal(n) => rel.push(n),
        }
    }
    Ok((dest.join(&rel), rel))
}

/// Create the parents of `rel` under `dest`, refusing to go through a
/// symlink (`ARCHIVE_EXTRACT_SECURE_SYMLINKS`).
fn prepare_parents(dest: &Path, rel: &Path) -> Result<(), Error> {
    let mut cur = dest.to_owned();
    let comps: Vec<_> = rel.components().collect();
    for c in comps.iter().take(comps.len().saturating_sub(1)) {
        cur.push(c);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(extract_error(format!(
                    "Cannot extract through symlink {}",
                    cur.display()
                )));
            }
            Ok(m) if m.is_dir() => {}
            Ok(_) => {
                std::fs::remove_file(&cur).map_err(|e| io_extract(&cur, e))?;
                mkdir(&cur, 0o755)?;
            }
            Err(_) => mkdir(&cur, 0o755)?,
        }
    }
    Ok(())
}

fn io_extract(p: &Path, e: io::Error) -> Error {
    extract_error(format!("{}: {}", p.display(), crate::error::strerror(&e)))
}

fn mkdir(p: &Path, mode: u32) -> Result<(), Error> {
    std::fs::DirBuilder::new()
        .mode(mode)
        .create(p)
        .map_err(|e| io_extract(p, e))
}

/// Remove whatever is at `p` (not following symlinks) unless it is a
/// directory and `keep_dir`. Returns whether a directory remains.
fn clear(p: &Path, keep_dir: bool) -> Result<bool, Error> {
    match std::fs::symlink_metadata(p) {
        Err(_) => Ok(false),
        Ok(m) if m.is_dir() => {
            if keep_dir {
                Ok(true)
            } else {
                std::fs::remove_dir(p).map_err(|e| io_extract(p, e))?;
                Ok(false)
            }
        }
        Ok(_) => {
            std::fs::remove_file(p).map_err(|e| io_extract(p, e))?;
            Ok(false)
        }
    }
}

/// `unpackTarfile`'s extraction of an (uncompressed) tar stream into `dest`.
pub fn extract(r: impl Read, dest: &Path) -> Result<(), Error> {
    let mut tar = TarReader::new(r);
    let mut dirs: Vec<(PathBuf, u32)> = Vec::new();
    loop {
        let h = match tar.next_header() {
            Ok(Some(h)) => h,
            Ok(None) => break,
            Err(e) => return Err(extract_error(e)),
        };
        let (path, rel) = member_path(dest, &h.path)?;
        if rel.as_os_str().is_empty() {
            // The destination itself (`./`): only a directory is possible.
            if h.kind != Kind::Directory {
                return Err(extract_error("Invalid empty pathname"));
            }
            continue;
        }
        prepare_parents(dest, &rel)?;
        let mode = h.mode & 0o777;
        match &h.kind {
            Kind::Directory => {
                if !clear(&path, true)? {
                    mkdir(&path, 0o755)?;
                }
                dirs.push((path, mode | 0o500));
            }
            Kind::File => {
                clear(&path, false)?;
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(mode)
                    .open(&path)
                    .map_err(|e| io_extract(&path, e))?;
                io::copy(&mut tar.data(), &mut f).map_err(|e| io_extract(&path, e))?;
            }
            Kind::Symlink(target) => {
                clear(&path, false)?;
                std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(target), &path)
                    .map_err(|e| io_extract(&path, e))?;
            }
            Kind::Hardlink(target) => {
                let (tpath, trel) = member_path(dest, target)?;
                // Refuse links resolved through a symlink, like the member.
                prepare_parents(dest, &trel)?;
                clear(&path, false)?;
                std::fs::hard_link(&tpath, &path).map_err(|e| io_extract(&path, e))?;
            }
            Kind::Special(t) => {
                return Err(extract_error(format!(
                    "unsupported member type '{}' for {}",
                    *t as char,
                    path.display()
                )));
            }
        }
    }
    // Directory modes last, deepest first, so that children could be
    // written (libarchive's fixup list). The umask still applies.
    for (p, mode) in dirs.into_iter().rev() {
        let mode = mode & !0o022;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode))
            .map_err(|e| io_extract(&p, e))?;
    }
    Ok(())
}

/// `unpackTarfile(tarFile, destDir)`.
pub fn unpack_tarfile(tar_file: &Path, dest: &Path) -> Result<(), Error> {
    let f = std::fs::File::open(tar_file).map_err(|e| {
        Error::new(format!(
            "failed to open archive: {}",
            hl(format!(
                "Failed to open '{}': {}",
                tar_file.display(),
                crate::error::strerror(&e)
            ))
        ))
    })?;
    std::fs::create_dir_all(dest)
        .map_err(|e| Error::io(format!("creating directory {}", hl_path(dest)), &e))?;
    let r =
        open_tarball(f).map_err(|e| Error::new(format!("failed to open archive: {}", hl(e))))?;
    extract(r, dest)
}
