//! Root discovery: `gcroots/`, `profiles/`, runtime roots and indirect roots.
//!
//! Mirrors `LocalStore::findRoots`, `findRootsNoTemp`, `findRuntimeRoots` and
//! `addIndirectRoot` in `nix:src/libstore/gc.cc`, and
//! `findRuntimeRootsUnchecked` in `nix:src/libstore/local-gc.cc`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use ekabuild_core::{Hash, HashAlgo, HashFormat, StoreDir, StorePath};
use tracing::{debug, warn};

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
    /// Ask ekabuild's root-run roots daemon (`ekabuild-roots`), which
    /// serves runtime roots *and* the targets of every permanent root
    /// (`gcroots/`, `profiles/`, indirect roots), resolved as root, and
    /// ends its reply with [`COMPLETE_SENTINEL`]. Same socket and protocol
    /// as [`RuntimeRoots::RootsDaemon`]; a reply without the sentinel is an
    /// error. Potential roots this process cannot read are then covered.
    RootsDaemonWithPermanent(PathBuf),
    /// No runtime roots (tests, or a daemon without `/proc` access).
    Disabled,
}

/// The base name `ekabuild-roots` sends last, after a complete reply: a
/// well-formed store path that is never valid, so upstream's
/// `requestRuntimeRoots` (which filters by `isValidPath`) ignores it, and
/// ekabuild tells a complete reply from one cut short by a crash (the
/// protocol has no end marker of its own: EOF after any prefix looks
/// complete).
pub const COMPLETE_SENTINEL: &str = "00000000000000000000000000000000-ekabuild-roots-complete";

/// A potential root the walk could not read for a reason other than
/// "dangling" (`EACCES`/`EPERM`): a link in a directory the unprivileged
/// daemon cannot search (`/root/result`, a 0700 home), or an unreadable
/// directory under `gcroots/` or `profiles/`. Upstream (running as root)
/// logs `cannot read potential root` and goes on; a deleting GC must not,
/// since the paths it protects would be collected (concern 221).
///
/// The rule (concern 223): only a reader that bypasses read and search
/// permission checks (root, or `CAP_DAC_READ_SEARCH` in the initial user
/// namespace: upstream's daemon, `ekabuild-roots`) sees what upstream
/// sees, so only it may skip such a root as upstream does
/// (`LocalStore::findRoots`, `nix:src/libstore/gc.cc`: `EACCES`,
/// `ENOENT`, `ENOTDIR` are logged and ignored). What even it cannot read
/// (a link inside another user's FUSE mount without `allow_root`, an
/// NFS home with `root_squash`) upstream collects too, and its owner made
/// it so; failing closed there let one user block every deleting GC. An
/// unprivileged reader cannot tell "unreadable to me" from "unreadable to
/// root", so it records the root and a deleting GC refuses (Decision 37
/// (a)), unless the root-run `ekabuild-roots` covered it. Errors other
/// than these (`EIO`, `ENOTCONN` from a dead FUSE daemon) fail every
/// reader's GC, as upstream.
#[derive(Debug)]
pub struct UnreadableRoot {
    /// What could not be read (the indirect root's target, or the entry).
    pub path: PathBuf,
    /// The root entry the walk came from (`gcroots/auto/<h>` for an
    /// indirect root; else the same as `path`).
    pub link: PathBuf,
    /// The error.
    pub error: io::Error,
}

impl std::fmt::Display for UnreadableRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "'{}'", self.path.display())?;
        if self.link != self.path {
            write!(f, " (from '{}')", self.link.display())?;
        }
        write!(f, ": {}", self.error)
    }
}

/// On-disk layout the GC reads. Every directory is injectable for tests.
#[derive(Debug, Clone)]
pub struct GcLayout {
    /// The logical store dir, e.g. `/nix/store`.
    pub store_dir: StoreDir,
    /// The physical store dir of a relocated ("chroot") store, e.g.
    /// `/ekabuild-root/nix/store` (`None`: the same as `store_dir`).
    /// The `/proc` scan also maps runtime roots under it to store paths
    /// (concern 36): processes run from the physical dir there. Upstream's
    /// scan only matches the logical dir (`findRuntimeRootsUnchecked`,
    /// `nix:src/libstore/local-gc.cc`, `isInStore`), so it misses them;
    /// matching more only adds roots.
    pub real_store_dir: Option<PathBuf>,
    /// The state dir, e.g. `/nix/var/nix`.
    pub state_dir: PathBuf,
    /// Runtime-root source.
    pub runtime_roots: RuntimeRoots,
    /// Whether this process reads potential roots with read and search
    /// permission checks bypassed (`CAP_DAC_READ_SEARCH` or
    /// `CAP_DAC_OVERRIDE` in the initial user namespace, as upstream's
    /// root daemon); `None` detects it ([`reader_bypasses_dac`]). See
    /// [`UnreadableRoot`] for what it changes (concern 223).
    pub privileged_reader: Option<bool>,
}

impl GcLayout {
    /// The upstream layout for `state_dir`, with runtime roots from `/proc`.
    pub fn new(store_dir: StoreDir, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            store_dir,
            real_store_dir: None,
            state_dir: state_dir.into(),
            runtime_roots: RuntimeRoots::Proc(PathBuf::from("/proc")),
            privileged_reader: None,
        }
    }

    /// Whether unreadable potential roots are skipped, as upstream (root)
    /// skips them, rather than collected as [`UnreadableRoot`]s.
    fn skips_unreadable(&self) -> bool {
        self.privileged_reader.unwrap_or_else(reader_bypasses_dac)
    }

    /// The `/proc` scan of [`find_runtime_roots_unchecked`] for this
    /// layout (logical and, if relocated, physical store dir).
    pub fn find_runtime_roots_unchecked(&self, proc_dir: &Path) -> Result<Roots, GcError> {
        find_runtime_roots_unchecked_relocated(
            proc_dir,
            &self.store_dir,
            self.real_store_dir.as_deref(),
        )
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
    ///
    /// Returns the potential roots that could not be read
    /// ([`UnreadableRoot`]), each logged as upstream does (`cannot read
    /// potential root`). A deleting GC must refuse to run if any is
    /// returned. With [`RuntimeRoots::RootsDaemonWithPermanent`] the list
    /// is empty: the root-run daemon resolved every permanent root (and its
    /// reply was complete), so what this process could not read is
    /// covered.
    pub fn find_roots_no_temp<V: PathValidity + ?Sized>(
        &self,
        store: &V,
        censor: bool,
        roots: &mut Roots,
    ) -> Result<Vec<UnreadableRoot>, GcError> {
        let store = &ByRef(store);
        let walker = Walker {
            store,
            store_dir: &self.store_dir,
            auto_dir: self.auto_roots_dir(),
            remove_stale: true,
            skip_unreadable: self.skips_unreadable(),
            unreadable: RefCell::new(Vec::new()),
            skipped: RefCell::new(Vec::new()),
        };
        walker.find_roots(&self.gcroots_dir(), None, roots)?;
        walker.find_roots(&self.profiles_dir(), None, roots)?;
        self.find_runtime_roots(store, censor, roots)?;
        // Already logged as upstream does (`cannot read potential root`).
        for u in walker.skipped.into_inner() {
            debug!("ignoring potential root {u}: unreadable even with permission checks bypassed");
        }
        let unreadable = walker.unreadable.into_inner();
        if matches!(
            self.runtime_roots,
            RuntimeRoots::RootsDaemonWithPermanent(_)
        ) {
            for u in &unreadable {
                debug!("potential root {u} covered by the roots daemon");
            }
            return Ok(Vec::new());
        }
        Ok(unreadable)
    }

    /// The store paths every permanent root (`gcroots/`, `profiles/`,
    /// indirect roots) names, **unchecked** (no validity filter) and
    /// without removing stale links: what `ekabuild-roots` serves, as root.
    /// Fails if any potential root cannot be read, naming it, unless this
    /// process is a privileged reader: then, as upstream's root daemon, it
    /// logs and skips roots even it cannot read (concern 223).
    pub fn find_permanent_roots_unchecked(&self) -> Result<Roots, GcError> {
        self.find_permanent_roots_reporting()
            .map(|(roots, _)| roots)
    }

    /// [`Self::find_permanent_roots_unchecked`], also returning the
    /// unreadable roots a privileged reader skipped (for its log).
    pub fn find_permanent_roots_reporting(&self) -> Result<(Roots, Vec<UnreadableRoot>), GcError> {
        struct AllValid;
        impl PathValidity for AllValid {
            fn is_valid_path(&self, _: &StorePath) -> Result<bool, BoxError> {
                Ok(true)
            }
        }
        let walker = Walker {
            store: &AllValid,
            store_dir: &self.store_dir,
            auto_dir: self.auto_roots_dir(),
            remove_stale: false,
            skip_unreadable: self.skips_unreadable(),
            unreadable: RefCell::new(Vec::new()),
            skipped: RefCell::new(Vec::new()),
        };
        let mut roots = Roots::new();
        walker.find_roots(&self.gcroots_dir(), None, &mut roots)?;
        walker.find_roots(&self.profiles_dir(), None, &mut roots)?;
        let unreadable = walker.unreadable.into_inner();
        if !unreadable.is_empty() {
            return Err(GcError::UnreadableRoots(unreadable));
        }
        Ok((roots, walker.skipped.into_inner()))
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
            RuntimeRoots::Proc(proc_dir) => self.find_runtime_roots_unchecked(proc_dir)?,
            RuntimeRoots::RootsDaemon(socket) => request_runtime_roots(socket, &self.store_dir)?,
            RuntimeRoots::RootsDaemonWithPermanent(socket) => {
                request_roots(socket, &self.store_dir, true)?
            }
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
    /// Remove dangling `gcroots/auto` links (upstream); not in the
    /// read-only `ekabuild-roots`.
    remove_stale: bool,
    /// A privileged reader: log and skip unreadable roots (upstream).
    skip_unreadable: bool,
    /// Roots skipped that way, for the caller's log.
    skipped: RefCell<Vec<UnreadableRoot>>,
    /// Potential roots that could not be read (see [`UnreadableRoot`]).
    unreadable: RefCell<Vec<UnreadableRoot>>,
}

/// Errors upstream treats as permanent and merely logs while finding roots.
const PERMANENT: [Errno; 3] = [Errno::ACCESS, Errno::NOENT, Errno::NOTDIR];

/// Of [`PERMANENT`], the errors that mean "exists but cannot be read", not
/// "gone": the root may still protect paths. `EPERM` too (e.g. a FUSE or
/// LSM refusal).
const UNREADABLE: [Errno; 2] = [Errno::ACCESS, Errno::PERM];

impl Walker<'_> {
    /// Records an unreadable potential root and logs it as upstream does.
    /// A privileged reader only logs it: upstream (root) ignores it too.
    fn unreadable(&self, path: &Path, link: &Path, error: io::Error) {
        crate::print_info!("cannot read potential root \"{}\"", path.display());
        let list = if self.skip_unreadable {
            &self.skipped
        } else {
            &self.unreadable
        };
        list.borrow_mut().push(UnreadableRoot {
            path: path.to_path_buf(),
            link: link.to_path_buf(),
            error,
        });
    }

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
            crate::print_info!(
                "skipping invalid root from \"{}\" to \"{}\"",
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
            Err(WalkError::Io(e)) if errno_is(&e, &UNREADABLE) => {
                self.unreadable(path, path, e);
                Ok(())
            }
            Err(WalkError::Io(e)) if errno_is(&e, &PERMANENT) => {
                crate::print_info!("cannot read potential root \"{}\"", path.display());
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
                        if self.remove_stale && is_in_dir(path, &self.auto_dir) {
                            crate::print_info!(
                                "removing stale link from \"{}\" to \"{}\"",
                                path.display(),
                                target.display()
                            );
                            let _ = fs::remove_file(path);
                        }
                    }
                    // Not dangling, just unreadable (`/root/result` for the
                    // unprivileged daemon): name the target, not the link.
                    Err(e) if errno_is(&e, &UNREADABLE) => self.unreadable(&target, path, e),
                    Err(e) => return Err(e.into()),
                    Ok(m) => {
                        // One hop only: the target must itself be a symlink
                        // into the store.
                        if !m.file_type().is_symlink() {
                            return Ok(());
                        }
                        let target2 = match fs::read_link(&target) {
                            Ok(t) => t,
                            Err(e) if errno_is(&e, &UNREADABLE) => {
                                self.unreadable(&target, path, e);
                                return Ok(());
                            }
                            Err(e) => return Err(e.into()),
                        };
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

fn scan_process(
    pid_dir: &Path,
    store_dir: &StoreDir,
    real_store_dir: Option<&StoreDir>,
    unchecked: &mut Unchecked,
) -> io::Result<()> {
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
    if let Some(real) = real_store_dir {
        for m in scan_store_paths(real, &env) {
            unchecked.entry(m).or_default().insert(label.clone());
        }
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
    find_runtime_roots_unchecked_relocated(proc_dir, store_dir, None)
}

/// [`find_runtime_roots_unchecked`] for a relocated store: targets under
/// the physical store dir `real_store_dir` (and its store paths in
/// `environ`) count as well, named under the logical `store_dir`
/// (concern 36; see [`GcLayout::real_store_dir`]).
pub fn find_runtime_roots_unchecked_relocated(
    proc_dir: &Path,
    store_dir: &StoreDir,
    real_store_dir: Option<&Path>,
) -> Result<Roots, GcError> {
    let real = real_store_dir
        .and_then(|p| p.to_str())
        .map(|p| p.trim_end_matches('/'))
        .filter(|p| !p.is_empty() && *p != store_dir.as_str())
        .map(StoreDir::new);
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
            match scan_process(&pid_dir, store_dir, real.as_ref(), &mut unchecked) {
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
        let path =
            to_store_path(store_dir, &target).or_else(|| to_store_path(real.as_ref()?, &target));
        if let Some(path) = path {
            roots.entry(path).or_default().extend(links);
        }
    }
    Ok(roots)
}

/// Whether this process bypasses read and search permission checks on
/// every file: `CAP_DAC_READ_SEARCH` (2) or `CAP_DAC_OVERRIDE` (1) in its
/// effective set (`/proc/self/status`, `CapEff`), and in the initial user
/// namespace (`/proc/self/uid_map` is the identity over all ids): a
/// namespace's capabilities do not reach files of unmapped owners. Any
/// read failure answers `false` (the safe side: fail closed).
pub fn reader_bypasses_dac() -> bool {
    let initial_ns = fs::read_to_string("/proc/self/uid_map").is_ok_and(|m| {
        let f: Vec<&str> = m.split_whitespace().collect();
        f == ["0", "0", "4294967295"]
    });
    initial_ns && fs::read_to_string("/proc/self/status").is_ok_and(|st| cap_eff_bypasses_dac(&st))
}

/// The `CapEff` test of [`reader_bypasses_dac`] on a `status` text.
fn cap_eff_bypasses_dac(status: &str) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .is_some_and(|caps| caps & 0b110 != 0)
}

/// Upstream `requestRuntimeRoots`: read NUL-terminated store paths from the
/// roots daemon until EOF; every label is [`CENSORED`].
pub fn request_runtime_roots(socket: &Path, store_dir: &StoreDir) -> Result<Roots, GcError> {
    request_roots(socket, store_dir, false)
}

/// [`request_runtime_roots`]; with `require_complete`, the reply must end
/// with [`COMPLETE_SENTINEL`] (`ekabuild-roots`), or it is an error: a
/// reply cut short would silently drop roots. The sentinel is never
/// returned.
pub fn request_roots(
    socket: &Path,
    store_dir: &StoreDir,
    require_complete: bool,
) -> Result<Roots, GcError> {
    let mut s =
        UnixStream::connect(socket).map_err(|e| GcError::io_path("connecting to", socket, e))?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf)
        .map_err(|e| GcError::io_path("reading from", socket, e))?;
    let mut roots = Roots::new();
    let mut complete = false;
    // `readLine(true, '\0')`: a final unterminated line still counts; an empty
    // line ends the stream.
    for line in buf.split(|&b| b == 0) {
        if line.is_empty() {
            break;
        }
        let line = String::from_utf8_lossy(line);
        let p = parse_store_path(store_dir, &line)?;
        if p.base_name() == COMPLETE_SENTINEL {
            complete = true;
            continue;
        }
        // Anything after the sentinel means it was not the end.
        complete = false;
        roots.entry(p).or_default().insert(CENSORED.to_owned());
    }
    if require_complete && !complete {
        warn!(
            "incomplete reply from the roots daemon at '{}'",
            socket.display()
        );
        return Err(GcError::io_path(
            "reading from",
            socket,
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete reply from the roots daemon (no end marker); refusing to trust it",
            ),
        ));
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
    fn cap_eff() {
        assert!(cap_eff_bypasses_dac(
            "Name:\tx\nCapEff:\t000001ffffffffff\n"
        ));
        assert!(cap_eff_bypasses_dac("CapEff:\t0000000000000004\n"));
        assert!(cap_eff_bypasses_dac("CapEff:\t0000000000000002\n"));
        assert!(!cap_eff_bypasses_dac("CapEff:\t0000000000080000\n"));
        assert!(!cap_eff_bypasses_dac("CapEff:\t0000000000000000\n"));
        assert!(!cap_eff_bypasses_dac("Name:\tx\n"));
    }

    #[test]
    fn indirect_root_name_matches_upstream_shape() {
        let n = indirect_root_name(Path::new("/home/u/result"));
        assert_eq!(n.len(), 32);
        assert!(!n.contains(':'));
    }
}
