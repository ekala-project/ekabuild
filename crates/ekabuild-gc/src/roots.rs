//! Root discovery: `gcroots/`, `profiles/`, runtime roots and indirect roots.
//!
//! Mirrors `LocalStore::findRoots`, `findRootsNoTemp`, `findRuntimeRoots` and
//! `addIndirectRoot` in `nix:src/libstore/gc.cc`, and
//! `findRuntimeRootsUnchecked` in `nix:src/libstore/local-gc.cc`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use ekabuild_core::{Hash, HashAlgo, HashFormat, StoreDir, StorePath};
use tracing::{debug, info};

use crate::error::{BoxError, Errno, GcError, errno_is};
use crate::paths::{
    abs_path, is_in_dir, is_in_store, parse_store_path, scan_store_paths, to_store_path,
};

/// Upstream `Roots`: store path → the set of link paths (or labels) that root
/// it. Ordered for determinism.
pub type Roots = BTreeMap<StorePath, BTreeSet<String>>;

/// Label that replaces runtime and temp-root links for untrusted clients
/// (`nix:src/libstore/gc.cc`, `censored`).
pub const CENSORED: &str = "{censored}";

/// Validity query used to filter roots (upstream `isValidPath`).
pub trait PathValidity {
    /// Whether `path` is valid. Never answer from a cached negative
    /// (Determinate #806 clears the path-info cache at GC start).
    fn is_valid_path(&self, path: &StorePath) -> Result<bool, BoxError>;
}

/// Where runtime roots come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeRoots {
    /// Scan a procfs mount (normally `/proc`), as upstream does on Linux.
    Proc(PathBuf),
    /// Ask an external roots daemon (`use-roots-daemon`,
    /// `<state>/gc-roots-socket/socket`): NUL-terminated paths until EOF.
    RootsDaemon(PathBuf),
    /// No runtime roots (tests, or a daemon without `/proc` access).
    Disabled,
}

/// On-disk layout the GC reads. Every directory is injectable for tests.
#[derive(Debug, Clone)]
pub struct GcLayout {
    /// The logical store dir, e.g. `/nix/store`.
    pub store_dir: StoreDir,
    /// The state dir, e.g. `/nix/var/nix`.
    pub state_dir: PathBuf,
    /// Runtime-root source.
    pub runtime_roots: RuntimeRoots,
}

impl GcLayout {
    /// The upstream layout for `state_dir`, with runtime roots from `/proc`.
    pub fn new(store_dir: StoreDir, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            store_dir,
            state_dir: state_dir.into(),
            runtime_roots: RuntimeRoots::Proc(PathBuf::from("/proc")),
        }
    }

    /// `<state>/gcroots`.
    pub fn gcroots_dir(&self) -> PathBuf {
        self.state_dir.join("gcroots")
    }

    /// `<state>/gcroots/auto`, home of indirect roots.
    pub fn auto_roots_dir(&self) -> PathBuf {
        self.gcroots_dir().join("auto")
    }

    /// `<state>/profiles`.
    pub fn profiles_dir(&self) -> PathBuf {
        self.state_dir.join("profiles")
    }

    /// `<state>/temproots`.
    pub fn temproots_dir(&self) -> PathBuf {
        self.state_dir.join("temproots")
    }

    /// `<state>/gc.lock`.
    pub fn gc_lock_path(&self) -> PathBuf {
        self.state_dir.join("gc.lock")
    }

    /// `<state>/gc-socket/socket`.
    pub fn gc_socket_path(&self) -> PathBuf {
        self.state_dir.join("gc-socket").join("socket")
    }

    /// `<state>/gc-roots-socket/socket` (`use-roots-daemon`).
    pub fn roots_daemon_socket_path(&self) -> PathBuf {
        self.state_dir.join("gc-roots-socket").join("socket")
    }

    /// Upstream `findRootsNoTemp`: `gcroots/` and `profiles/` (validity
    /// filtered, never censored), then runtime roots (validity filtered,
    /// censored if `censor`).
    pub fn find_roots_no_temp<V: PathValidity + ?Sized>(
        &self,
        store: &V,
        censor: bool,
        roots: &mut Roots,
    ) -> Result<(), GcError> {
        let store = &ByRef(store);
        let walker = Walker {
            store,
            store_dir: &self.store_dir,
            auto_dir: self.auto_roots_dir(),
        };
        walker.find_roots(&self.gcroots_dir(), None, roots)?;
        walker.find_roots(&self.profiles_dir(), None, roots)?;
        self.find_runtime_roots(store, censor, roots)
    }

    /// Upstream `findRuntimeRoots`: unchecked runtime roots, filtered to valid
    /// paths, with labels replaced by [`CENSORED`] if `censor`.
    pub fn find_runtime_roots<V: PathValidity + ?Sized>(
        &self,
        store: &V,
        censor: bool,
        roots: &mut Roots,
    ) -> Result<(), GcError> {
        let unchecked = match &self.runtime_roots {
            RuntimeRoots::Proc(proc_dir) => {
                find_runtime_roots_unchecked(proc_dir, &self.store_dir)?
            }
            RuntimeRoots::RootsDaemon(socket) => request_runtime_roots(socket, &self.store_dir)?,
            RuntimeRoots::Disabled => Roots::new(),
        };
        for (path, links) in unchecked {
            if !store.is_valid_path(&path).map_err(GcError::Store)? {
                continue;
            }
            debug!("got additional root '{}/{}'", self.store_dir.as_str(), path);
            let entry = roots.entry(path).or_default();
            if censor {
                entry.insert(CENSORED.to_owned());
            } else {
                entry.extend(links);
            }
        }
        Ok(())
    }

    /// Upstream `addIndirectRoot` (op 12): create
    /// `gcroots/auto/<nix32(sha1(path))>` → `path`, atomically replacing any
    /// existing link. `path` must already be absolute (the daemon applies
    /// `absPath`).
    pub fn add_indirect_root(&self, path: &Path) -> Result<PathBuf, GcError> {
        let link = self.auto_roots_dir().join(indirect_root_name(path));
        make_symlink(&link, path)?;
        Ok(link)
    }
}

/// The `gcroots/auto` entry name for an indirect root: `nix32(sha1(path))`
/// without an algorithm prefix (`nix:src/libstore/gc.cc`, `addIndirectRoot`).
pub fn indirect_root_name(path: &Path) -> String {
    Hash::compute(HashAlgo::Sha1, path.as_os_str().as_encoded_bytes())
        .to_string_as(HashFormat::Nix32, false)
}

/// Upstream `makeSymlink`: create `<link>.tmp-<pid>-<n>` then rename over
/// `link`, creating the parent directory if needed.
fn make_symlink(link: &Path, target: &Path) -> Result<(), GcError> {
    if let Some(parent) = link.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| GcError::io_path("creating directory", parent, e))?;
    }
    let pid = std::process::id();
    for n in 0u32.. {
        let mut tmp = link.as_os_str().to_owned();
        tmp.push(format!(".tmp-{pid}-{n}"));
        let tmp = PathBuf::from(tmp);
        match std::os::unix::fs::symlink(target, &tmp) {
            Ok(()) => {
                return fs::rename(&tmp, link).map_err(|e| {
                    let _ = fs::remove_file(&tmp);
                    GcError::io_path("renaming symlink to", link, e)
                });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(GcError::io_path("creating symlink", &tmp, e)),
        }
    }
    unreachable!("u32 range exhausted")
}

/// Sized wrapper so an unsized store can be used as `&dyn PathValidity`.
struct ByRef<'a, V: ?Sized>(&'a V);

impl<V: PathValidity + ?Sized> PathValidity for ByRef<'_, V> {
    fn is_valid_path(&self, path: &StorePath) -> Result<bool, BoxError> {
        self.0.is_valid_path(path)
    }
}

struct Walker<'a> {
    store: &'a dyn PathValidity,
    store_dir: &'a StoreDir,
    auto_dir: PathBuf,
}

/// Errors upstream treats as permanent and merely logs while finding roots.
const PERMANENT: [Errno; 3] = [Errno::ACCESS, Errno::NOENT, Errno::NOTDIR];

impl Walker<'_> {
    fn found_root(&self, link: &Path, target: &str, roots: &mut Roots) -> Result<(), GcError> {
        // `toStorePath` throws `BadStorePath` for unparsable heads: ignored.
        let Some(path) = to_store_path(self.store_dir, target) else {
            return Ok(());
        };
        if self.store.is_valid_path(&path).map_err(GcError::Store)? {
            roots
                .entry(path)
                .or_default()
                .insert(link.to_string_lossy().into_owned());
        } else {
            info!(
                "skipping invalid root from '{}' to '{}'",
                link.display(),
                target
            );
        }
        Ok(())
    }

    /// Upstream `LocalStore::findRoots(path, type, roots)`. `file_type` is the
    /// `symlink_status` type (`None` = not yet known).
    fn find_roots(
        &self,
        path: &Path,
        file_type: Option<fs::FileType>,
        roots: &mut Roots,
    ) -> Result<(), GcError> {
        match self.find_roots_inner(path, file_type, roots) {
            Ok(()) => Ok(()),
            Err(WalkError::Io(e)) if errno_is(&e, &PERMANENT) => {
                info!("cannot read potential root '{}'", path.display());
                Ok(())
            }
            Err(WalkError::Io(e)) => Err(GcError::io_path("finding GC roots in", path, e)),
            Err(WalkError::Gc(e)) => Err(e),
        }
    }

    fn find_roots_inner(
        &self,
        path: &Path,
        file_type: Option<fs::FileType>,
        roots: &mut Roots,
    ) -> Result<(), WalkError> {
        let file_type = match file_type {
            Some(t) => t,
            None => match fs::symlink_metadata(path) {
                Ok(m) => m.file_type(),
                // `symlink_status` reports `not_found` without throwing.
                Err(e) if errno_is(&e, &[Errno::NOENT, Errno::NOTDIR]) => return Ok(()),
                Err(e) => return Err(e.into()),
            },
        };

        if file_type.is_dir() {
            // Directory read errors are not ignored (Determinate #754: "GC
            // could miss roots"); only the permanent ones above are.
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let ty = entry.file_type()?;
                self.find_roots(&entry.path(), Some(ty), roots)?;
            }
        } else if file_type.is_symlink() {
            let target = fs::read_link(path)?;
            let target_str = target.to_string_lossy();
            if is_in_store(self.store_dir, &target_str) {
                self.found_root(path, &target_str, roots)?;
            } else {
                // Indirect root: resolve relative to the link's directory.
                let parent = path.parent().unwrap_or(Path::new("/"));
                let target = abs_path(&target, parent);
                match fs::symlink_metadata(&target) {
                    Err(e) if errno_is(&e, &[Errno::NOENT, Errno::NOTDIR]) => {
                        if is_in_dir(path, &self.auto_dir) {
                            info!(
                                "removing stale link from '{}' to '{}'",
                                path.display(),
                                target.display()
                            );
                            let _ = fs::remove_file(path);
                        }
                    }
                    Err(e) => return Err(e.into()),
                    Ok(m) => {
                        // One hop only: the target must itself be a symlink
                        // into the store.
                        if !m.file_type().is_symlink() {
                            return Ok(());
                        }
                        let target2 = fs::read_link(&target)?;
                        let target2 = target2.to_string_lossy();
                        if is_in_store(self.store_dir, &target2) {
                            self.found_root(&target, &target2, roots)?;
                        }
                    }
                }
            }
        } else if file_type.is_file() {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default();
            let full = format!("{}/{}", self.store_dir.as_str(), name);
            if let Some(sp) = crate::paths::maybe_parse_store_path(self.store_dir, &full)
                && self.store.is_valid_path(&sp).map_err(GcError::Store)?
            {
                roots
                    .entry(sp)
                    .or_default()
                    .insert(path.to_string_lossy().into_owned());
            }
        }
        Ok(())
    }
}

enum WalkError {
    Io(io::Error),
    Gc(GcError),
}

impl From<io::Error> for WalkError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<GcError> for WalkError {
    fn from(e: GcError) -> Self {
        Self::Gc(e)
    }
}

/// Errors upstream ignores while scanning one process.
const PROC_GONE: [Errno; 3] = [Errno::NOENT, Errno::ACCESS, Errno::SRCH];

type Unchecked = BTreeMap<String, BTreeSet<String>>;

fn read_proc_link(file: &Path, unchecked: &mut Unchecked) -> io::Result<()> {
    match fs::read_link(file) {
        Ok(buf) => {
            if buf.is_absolute() {
                unchecked
                    .entry(buf.to_string_lossy().into_owned())
                    .or_default()
                    .insert(file.to_string_lossy().into_owned());
            }
            Ok(())
        }
        Err(e) if errno_is(&e, &PROC_GONE) => Ok(()),
        Err(e) => Err(e),
    }
}

/// `^\s*\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(/\S+)\s*$` on one `maps` line: exactly
/// six whitespace-separated fields, the last starting with `/`. A
/// `… (deleted)` line has seven fields and does not match.
fn maps_line_path(line: &str) -> Option<&str> {
    // Boost's `\s` also matches `\v`, which `char::is_ascii_whitespace` lacks.
    let is_space = |c: char| c.is_ascii_whitespace() || c == '\x0b';
    let mut fields = line.split(is_space).filter(|f| !f.is_empty());
    let path = fields.nth(5)?;
    (fields.next().is_none() && path.starts_with('/')).then_some(path)
}

fn scan_process(pid_dir: &Path, store_dir: &StoreDir, unchecked: &mut Unchecked) -> io::Result<()> {
    read_proc_link(&pid_dir.join("exe"), unchecked)?;
    read_proc_link(&pid_dir.join("cwd"), unchecked)?;

    let fd_dir = pid_dir.join("fd");
    let entries = match fs::read_dir(&fd_dir) {
        Ok(it) => it,
        Err(e) if errno_is(&e, &[Errno::NOENT, Errno::ACCESS]) => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) if errno_is(&e, &[Errno::SRCH]) => return Ok(()),
            Err(e) => return Err(e),
        };
        if !entry.file_name().as_encoded_bytes().starts_with(b".") {
            read_proc_link(&entry.path(), unchecked)?;
        }
    }

    let map_file = pid_dir.join("maps");
    let maps = fs::read(&map_file)?;
    let label = map_file.to_string_lossy().into_owned();
    for line in String::from_utf8_lossy(&maps).split('\n') {
        if let Some(p) = maps_line_path(line) {
            unchecked
                .entry(p.to_owned())
                .or_default()
                .insert(label.clone());
        }
    }

    let env_file = pid_dir.join("environ");
    let env = fs::read(&env_file)?;
    let label = env_file.to_string_lossy().into_owned();
    for m in scan_store_paths(store_dir, &env) {
        unchecked.entry(m).or_default().insert(label.clone());
    }
    Ok(())
}

/// Upstream `findRuntimeRootsUnchecked` (Linux): for every `<proc>/<digits>`,
/// `exe`, `cwd`, `fd/*`, the `maps` path column and store paths in `environ`;
/// then the contents of `<proc>/sys/kernel/{modprobe,fbsplash,poweroff_cmd}`.
/// Targets are mapped to their store path; validity is *not* checked.
pub fn find_runtime_roots_unchecked(
    proc_dir: &Path,
    store_dir: &StoreDir,
) -> Result<Roots, GcError> {
    let mut unchecked = Unchecked::new();

    // Upstream silently skips the scan if `/proc` cannot be opened.
    if let Ok(dir) = fs::read_dir(proc_dir) {
        for ent in dir {
            let ent = ent.map_err(|e| GcError::io_path("iterating", proc_dir, e))?;
            let name = ent.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let pid_dir = proc_dir.join(name);
            match scan_process(&pid_dir, store_dir, &mut unchecked) {
                Ok(()) => {}
                // The process may have exited, or not be ours to look at.
                Err(e) if errno_is(&e, &PROC_GONE) => {}
                Err(e) => return Err(GcError::io_path("scanning", &pid_dir, e)),
            }
        }
    }

    for f in ["modprobe", "fbsplash", "poweroff_cmd"] {
        let path = proc_dir.join("sys/kernel").join(f);
        match fs::read(&path) {
            // The whole content, trailing newline included, is the target.
            Ok(c) => {
                unchecked
                    .entry(String::from_utf8_lossy(&c).into_owned())
                    .or_default()
                    .insert(path.to_string_lossy().into_owned());
            }
            Err(e) if errno_is(&e, &[Errno::NOENT, Errno::ACCESS]) => {}
            Err(e) => return Err(GcError::io_path("reading", &path, e)),
        }
    }

    let mut roots = Roots::new();
    for (target, links) in unchecked {
        if let Some(path) = to_store_path(store_dir, &target) {
            roots.entry(path).or_default().extend(links);
        }
    }
    Ok(roots)
}

/// Upstream `requestRuntimeRoots`: read NUL-terminated store paths from the
/// roots daemon until EOF; every label is [`CENSORED`].
pub fn request_runtime_roots(socket: &Path, store_dir: &StoreDir) -> Result<Roots, GcError> {
    let mut s =
        UnixStream::connect(socket).map_err(|e| GcError::io_path("connecting to", socket, e))?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf)
        .map_err(|e| GcError::io_path("reading from", socket, e))?;
    let mut roots = Roots::new();
    // `readLine(true, '\0')`: a final unterminated line still counts; an empty
    // line ends the stream.
    for line in buf.split(|&b| b == 0) {
        if line.is_empty() {
            break;
        }
        let line = String::from_utf8_lossy(line);
        let p = parse_store_path(store_dir, &line)?;
        roots.entry(p).or_default().insert(CENSORED.to_owned());
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_regex() {
        let l = "7f00-7f01 r-xp 00000000 fd:01 123   /nix/store/x-a/lib/libc.so.6";
        assert_eq!(maps_line_path(l), Some("/nix/store/x-a/lib/libc.so.6"));
        assert_eq!(
            maps_line_path(&format!("  {l}  ")),
            Some("/nix/store/x-a/lib/libc.so.6")
        );
        assert_eq!(maps_line_path(&format!("{l} (deleted)")), None);
        assert_eq!(
            maps_line_path("7f00-7f01 rw-p 00000000 00:00 0 [heap]"),
            None
        );
        assert_eq!(maps_line_path("7f00-7f01 rw-p 00000000 00:00 0"), None);
    }

    #[test]
    fn indirect_root_name_matches_upstream_shape() {
        let n = indirect_root_name(Path::new("/home/u/result"));
        assert_eq!(n.len(), 32);
        assert!(!n.contains(':'));
    }
}
