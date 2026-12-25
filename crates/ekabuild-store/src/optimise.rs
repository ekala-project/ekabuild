//! Hard-link deduplication of the store dir, exactly as upstream's
//! `nix-store --optimise` and `auto-optimise-store`
//! (`nix:src/libstore/optimise-store.cc`).
//!
//! The CAS deduplicates ekabuild's own copy of every path; this is about
//! the store dir, which stays authoritative and must look the way upstream
//! leaves it (Decision 3): every regular file and symlink of an optimised
//! path is a hard link to `<store>/.links/<nix32 sha256 of its NAR>`, so
//! files with equal contents *and* equal executable bit share one inode.
//!
//! What upstream does, and so this module:
//!
//! - **Skips** files already known to be linked (their inode is in
//!   `.links`, loaded once per `optimiseStore`; empty for
//!   `auto-optimise-store`), writable regular files (`skipping suspicious
//!   writable file`), and anything but regular files and symlinks (Linux
//!   can hard-link symlinks: upstream's `CAN_LINK_SYMLINK`).
//! - **Checks** an existing `.links` entry: a size mismatch (or, with
//!   repair, a hash mismatch) removes it as corrupted.
//! - **Links** by creating `.links/<hash>` if missing (`EEXIST` from a
//!   concurrent optimiser is fine; `ENOSPC`, a full ext4 directory index,
//!   skips the file), then a temporary hard link
//!   `<store>/.tmp-link-<pid>-<n>` to the `.links` entry, renamed over the
//!   file, so the replacement is atomic. `EMLINK` (too many links, on the
//!   link or on the rename) skips the file; `ENOENT` on the temporary link
//!   (a concurrent GC removed the entry) too.
//! - **Toggles** the containing directory writable for the rename (unless
//!   it is the store dir itself) and canonicalises it afterwards: mode
//!   0555 and mtime 1 (`canonicaliseTimestampAndPermissions`).
//! - **Counts** each replaced file: `filesLinked`, `bytesFreed += st_size`
//!   (and the blocks, for the `resFileLinked` result).

use std::collections::HashSet;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

use ekabuild_core::HashFormat;
use rustix::fs::{AtFlags, utimensat};

use crate::fsutil::{CANONICAL_MTIME, canonical_times};
use crate::verify::dump_digest;

/// The name of the links directory in the store dir.
pub const LINKS_DIR: &str = ".links";

/// Upstream `OptimiseStats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OptimiseStats {
    /// Files replaced by a hard link.
    pub files_linked: u64,
    /// The sum of their sizes (`st_size`).
    pub bytes_freed: u64,
    /// The sum of their `st_blocks` (512-byte units).
    pub blocks_freed: u64,
}

/// Upstream `InodeHash`: inodes known to be in `.links`.
pub type InodeHash = HashSet<u64>;

/// Where messages of an optimisation go (upstream's logger).
pub trait OptimiseLog {
    /// `warn()`.
    fn warn(&mut self, msg: &str);
    /// `printInfo()`/`printError()` for non-fatal problems.
    fn info(&mut self, msg: &str);
    /// `act->result(resFileLinked, size, blocks)`.
    fn file_linked(&mut self, _size: u64, _blocks: u64) {}
}

/// Logs to the process's stderr (the daemon log).
#[derive(Debug, Default, Clone, Copy)]
pub struct StderrLog;

impl OptimiseLog for StderrLog {
    fn warn(&mut self, msg: &str) {
        eprintln!("warning: {msg}");
    }

    fn info(&mut self, msg: &str) {
        eprintln!("{msg}");
    }
}

/// `<real store dir>/.links`.
pub fn links_dir(real_store_dir: &Path) -> PathBuf {
    real_store_dir.join(LINKS_DIR)
}

/// Creates `<real store dir>/.links` (and missing parents) if needed, as
/// upstream's `LocalStore` constructor does (`createDirs(linksDir)`).
pub fn create_links_dir(real_store_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(links_dir(real_store_dir))
}

fn ctx(what: &str, path: &Path) -> impl FnOnce(io::Error) -> io::Error {
    let msg = format!("{what} \"{}\"", path.display());
    move |e| io::Error::new(e.kind(), format!("{msg}: {e}"))
}

/// Upstream `loadInodeHash`: the inode of every entry of `.links`.
pub fn load_inode_hash(links_dir: &Path) -> io::Result<InodeHash> {
    use std::os::unix::fs::DirEntryExt;
    let mut h = InodeHash::new();
    for e in fs::read_dir(links_dir).map_err(ctx("opening directory", links_dir))? {
        h.insert(e.map_err(ctx("reading directory", links_dir))?.ino());
    }
    Ok(h)
}

/// Upstream `readDirectoryIgnoringInodes`: the entries of `path` whose
/// inode (from `readdir`) is not in `inode_hash`.
fn read_dir_ignoring_inodes(path: &Path, inode_hash: &InodeHash) -> io::Result<Vec<PathBuf>> {
    use std::os::unix::fs::DirEntryExt;
    let mut names = Vec::new();
    for e in fs::read_dir(path).map_err(ctx("opening directory", path))? {
        let e = e.map_err(ctx("reading directory", path))?;
        if !inode_hash.contains(&e.ino()) {
            names.push(e.path());
        }
    }
    Ok(names)
}

/// Upstream `makeTempPath(root, suffix)`: `<root>/<suffix>-<pid>-<n>`,
/// with a process-wide counter starting at a random value.
fn make_temp_path(root: &Path, suffix: &str) -> PathBuf {
    static COUNTER: OnceLock<AtomicU32> = OnceLock::new();
    let c = COUNTER.get_or_init(|| {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u32(std::process::id());
        AtomicU32::new(h.finish() as u32)
    });
    let n = c.fetch_add(1, Ordering::Relaxed);
    root.join(format!("{suffix}-{}-{n}", std::process::id()))
}

/// Upstream `canonicaliseTimestampAndPermissions`
/// (`nix:src/libstore/posix-fs-canonicalise.cc`): mode 0444 or 0555
/// (directories and owner-executable files), mtime 1. Symlinks keep
/// their mode.
pub fn canonicalise_timestamp_and_permissions(path: &Path) -> io::Result<()> {
    let st = fs::symlink_metadata(path)?;
    if !st.file_type().is_symlink() {
        let mode = st.mode() & 0o7777;
        let is_dir = st.is_dir();
        if (mode != 0o444 || is_dir) && mode != 0o555 {
            let exec = if mode & 0o100 != 0 || is_dir {
                0o111
            } else {
                0
            };
            fs::set_permissions(path, fs::Permissions::from_mode(0o444 | exec))?;
        }
    }
    if st.mtime() != CANONICAL_MTIME {
        utimensat(
            rustix::fs::CWD,
            path,
            &canonical_times(),
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
    }
    Ok(())
}

/// Upstream `MakeReadOnly`: canonicalises the directory on drop.
struct MakeReadOnly<'a>(Option<&'a Path>);

impl Drop for MakeReadOnly<'_> {
    fn drop(&mut self) {
        if let Some(p) = self.0 {
            let _ = canonicalise_timestamp_and_permissions(p);
        }
    }
}

fn errno(e: &io::Error) -> Option<rustix::io::Errno> {
    e.raw_os_error().map(rustix::io::Errno::from_raw_os_error)
}

/// One optimisation run over a store dir (upstream `optimisePath_` with
/// its `stats`, `inodeHash` and `repair` arguments).
pub struct Optimiser<'a> {
    real_store_dir: &'a Path,
    links_dir: PathBuf,
    repair: bool,
    /// The accumulated statistics.
    pub stats: OptimiseStats,
    /// Inodes known to be linked.
    pub inode_hash: InodeHash,
    log: &'a mut dyn OptimiseLog,
}

impl std::fmt::Debug for Optimiser<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Optimiser")
            .field("real_store_dir", &self.real_store_dir)
            .field("repair", &self.repair)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl<'a> Optimiser<'a> {
    /// An optimiser with an empty inode hash (what `auto-optimise-store`
    /// uses, upstream `LocalStore::optimisePath`).
    pub fn new(real_store_dir: &'a Path, repair: bool, log: &'a mut dyn OptimiseLog) -> Self {
        Self {
            real_store_dir,
            links_dir: links_dir(real_store_dir),
            repair,
            stats: OptimiseStats::default(),
            inode_hash: InodeHash::new(),
            log,
        }
    }

    /// Loads the inode hash from `.links` (what `optimiseStore` does
    /// first).
    pub fn load_inode_hash(&mut self) -> io::Result<()> {
        self.inode_hash = load_inode_hash(&self.links_dir)?;
        Ok(())
    }

    /// Optimises the filesystem object at `path` (a store path's real
    /// path, recursively).
    pub fn optimise_path(&mut self, path: &Path) -> io::Result<()> {
        let st = fs::symlink_metadata(path).map_err(ctx("getting status of", path))?;
        let ft = st.file_type();
        if ft.is_dir() {
            for p in read_dir_ignoring_inodes(path, &self.inode_hash)? {
                self.optimise_path(&p)?;
            }
            return Ok(());
        }
        // We can hard link regular files and symlinks.
        if !ft.is_file() && !ft.is_symlink() {
            return Ok(());
        }
        if ft.is_file() && st.mode() & 0o200 != 0 {
            self.log.warn(&format!(
                "skipping suspicious writable file '\"{}\"'",
                path.display()
            ));
            return Ok(());
        }
        // This can still happen on top-level files.
        if st.nlink() > 1 && self.inode_hash.contains(&st.ino()) {
            return Ok(());
        }

        // The NAR hash includes the executable bit, and of a symlink its
        // target, so only identical store objects share an inode.
        let hash = dump_digest(path)
            .map_err(|e| io::Error::other(format!("hashing \"{}\": {e}", path.display())))?
            .hash;
        let link_path = self
            .links_dir
            .join(hash.to_string_as(HashFormat::Nix32, false));

        // Maybe delete the link, if it has been corrupted.
        if let Ok(st_link) = fs::symlink_metadata(&link_path) {
            let corrupted = st.size() != st_link.size()
                || (self.repair
                    && dump_digest(&link_path)
                        .map_err(|e| {
                            io::Error::other(format!("hashing \"{}\": {e}", link_path.display()))
                        })?
                        .hash
                        != hash);
            if corrupted {
                self.log.warn(&format!(
                    "removing corrupted link \"{}\"",
                    link_path.display()
                ));
                self.log.warn(
                    "There may be more corrupted paths.\nYou should run `nix-store --verify --check-contents --repair` to fix them all",
                );
                match fs::remove_file(&link_path) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => {
                        return Err(ctx("removing", &link_path)(e));
                    }
                    _ => {}
                }
            }
        }

        if fs::symlink_metadata(&link_path).is_err() {
            // Create a hard link in the links directory.
            match fs::hard_link(path, &link_path) {
                Ok(()) => {
                    self.inode_hash.insert(st.ino());
                }
                // Another process created it first: fall through.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                // On ext4, probably a full directory index: skip the file.
                Err(e) if errno(&e) == Some(rustix::io::Errno::NOSPC) => {
                    self.log.info(&format!(
                        "cannot link \"{}\" to '\"{}\"': {e}",
                        link_path.display(),
                        path.display()
                    ));
                    return Ok(());
                }
                Err(e) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "creating hard link from \"{}\" to \"{}\": {e}",
                            link_path.display(),
                            path.display()
                        ),
                    ));
                }
            }
        }

        // A concurrent GC may have removed the link since: a later pass
        // will deduplicate the file.
        let st_link = match fs::symlink_metadata(&link_path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(ctx("getting status of", &link_path)(e)),
        };
        if st.ino() == st_link.ino() {
            return Ok(());
        }

        // Make the containing directory writable, unless it is the store
        // dir itself; canonicalise it again when done.
        let dir = path.parent().unwrap_or(self.real_store_dir);
        let must_toggle = dir != self.real_store_dir;
        if must_toggle {
            let d = fs::symlink_metadata(dir).map_err(ctx("getting status of", dir))?;
            fs::set_permissions(dir, fs::Permissions::from_mode((d.mode() | 0o200) & 0o7777))
                .map_err(ctx("making writable", dir))?;
        }
        let _ro = MakeReadOnly(must_toggle.then_some(dir));

        let temp_link = make_temp_path(self.real_store_dir, ".tmp-link");
        match fs::hard_link(&link_path, &temp_link) {
            Ok(()) => {
                self.inode_hash.insert(st.ino());
            }
            Err(e) if errno(&e) == Some(rustix::io::Errno::MLINK) => {
                // Too many links to one file (likely an empty one).
                if st.size() != 0 {
                    self.log.info(&format!(
                        "\"{}\" has maximum number of links",
                        link_path.display()
                    ));
                }
                return Ok(());
            }
            // A concurrent GC removed the link.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "creating hard link from \"{}\" to \"{}\": {e}",
                        link_path.display(),
                        temp_link.display()
                    ),
                ));
            }
        }

        // Atomically replace the old file with the new hard link.
        if let Err(e) = fs::rename(&temp_link, path) {
            if let Err(e2) = fs::remove_file(&temp_link) {
                self.log.info(&format!(
                    "unable to unlink \"{}\": {e2}",
                    temp_link.display()
                ));
            }
            // Some file systems run out of links on the rename.
            if errno(&e) == Some(rustix::io::Errno::MLINK) {
                return Ok(());
            }
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "renaming \"{}\" to \"{}\": {e}",
                    temp_link.display(),
                    path.display()
                ),
            ));
        }

        self.stats.files_linked += 1;
        self.stats.bytes_freed += st.size();
        self.stats.blocks_freed += st.blocks();
        self.log.file_linked(st.size(), st.blocks());
        Ok(())
    }
}

/// Upstream `renderSize` (`nix:src/libutil/util.cc`): one decimal and a
/// binary unit, e.g. `0.0 KiB`, `1.5 MiB` (bytes show as KiB).
pub fn render_size(value: i64) -> String {
    const UNITS: [char; 9] = [' ', 'K', 'M', 'G', 'T', 'P', 'E', 'Z', 'Y'];
    let mut unit = 0;
    let mut abs = value.unsigned_abs();
    while abs > 1024 && unit < UNITS.len() - 1 {
        unit += 1;
        abs /= 1024;
    }
    let power = unit.max(1);
    let v = value as f64 / 1024f64.powi(power as i32);
    format!("{v:.1} {}iB", UNITS[power])
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[derive(Default)]
    struct Collect(Vec<String>, u64);

    impl OptimiseLog for Collect {
        fn warn(&mut self, msg: &str) {
            self.0.push(format!("warning: {msg}"));
        }
        fn info(&mut self, msg: &str) {
            self.0.push(msg.to_owned());
        }
        fn file_linked(&mut self, _: u64, _: u64) {
            self.1 += 1;
        }
    }

    fn mk_path(store: &Path, name: &str, files: &[(&str, &[u8], u32)]) -> PathBuf {
        let p = store.join(name);
        fs::create_dir(&p).unwrap();
        for (n, c, mode) in files {
            let f = p.join(n);
            fs::write(&f, c).unwrap();
            fs::set_permissions(&f, fs::Permissions::from_mode(*mode)).unwrap();
        }
        std::os::unix::fs::symlink("target", p.join("link")).unwrap();
        canonicalise_timestamp_and_permissions(&p).unwrap();
        p
    }

    fn ino(p: &Path) -> u64 {
        fs::symlink_metadata(p).unwrap().ino()
    }

    #[test]
    fn links_identical_files_like_upstream() {
        let t = crate::testutil::TestDir::new().unwrap();
        let store = t.path();
        create_links_dir(store).unwrap();
        let a = mk_path(
            store,
            "a",
            &[("foo", b"hello\n", 0o444), ("x", b"hello\n", 0o555)],
        );
        let b = mk_path(store, "b", &[("foo", b"hello\n", 0o444)]);
        let mut log = Collect::default();
        let mut o = Optimiser::new(store, false, &mut log);
        o.load_inode_hash().unwrap();
        o.optimise_path(&a).unwrap();
        o.optimise_path(&b).unwrap();
        let stats = o.stats;
        // b/foo and b/link are replaced; a's files became the links.
        assert_eq!(stats.files_linked, 2);
        assert_eq!(stats.bytes_freed, 6 + "target".len() as u64);
        assert_eq!(ino(&a.join("foo")), ino(&b.join("foo")));
        assert_eq!(fs::symlink_metadata(a.join("foo")).unwrap().nlink(), 3);
        // Executable bit differs: not linked to foo.
        assert_ne!(ino(&a.join("x")), ino(&a.join("foo")));
        assert_eq!(ino(&a.join("link")), ino(&b.join("link")));
        // Canonical directories again, no temporary links left.
        let st = fs::symlink_metadata(&b).unwrap();
        assert_eq!(st.mode() & 0o7777, 0o555);
        assert_eq!(st.mtime(), 1);
        let names: Vec<_> = fs::read_dir(store)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(
            names.iter().all(|n| !n.starts_with(".tmp-link")),
            "{names:?}"
        );
        // The `.links` name is the nix32 NAR hash of the file.
        let h = dump_digest(&a.join("foo"))
            .unwrap()
            .hash
            .to_string_as(HashFormat::Nix32, false);
        assert_eq!(ino(&store.join(".links").join(h)), ino(&a.join("foo")));
        assert_eq!(log.1, 2);

        // A second run finds nothing to do.
        let mut log = Collect::default();
        let mut o = Optimiser::new(store, false, &mut log);
        o.load_inode_hash().unwrap();
        o.optimise_path(&a).unwrap();
        o.optimise_path(&b).unwrap();
        assert_eq!(o.stats, OptimiseStats::default());
        crate::make_tree_writable(store).unwrap();
    }

    #[test]
    fn skips_writable_and_replaces_corrupted_links() {
        let t = crate::testutil::TestDir::new().unwrap();
        let store = t.path();
        create_links_dir(store).unwrap();
        let a = mk_path(store, "a", &[("w", b"data", 0o644), ("f", b"data", 0o444)]);
        let h = dump_digest(&a.join("f"))
            .unwrap()
            .hash
            .to_string_as(HashFormat::Nix32, false);
        fs::write(store.join(".links").join(&h), b"wrong size").unwrap();
        let mut log = Collect::default();
        let mut o = Optimiser::new(store, false, &mut log);
        o.optimise_path(&a).unwrap();
        assert!(
            log.0
                .iter()
                .any(|m| m.contains("skipping suspicious writable file")),
            "{:?}",
            log.0
        );
        assert!(log.0.iter().any(|m| m.contains("removing corrupted link")));
        assert_eq!(ino(&store.join(".links").join(&h)), ino(&a.join("f")));
        crate::make_tree_writable(store).unwrap();
    }

    #[test]
    fn render_size_matches_upstream() {
        assert_eq!(render_size(0), "0.0 KiB");
        assert_eq!(render_size(100), "0.1 KiB");
        assert_eq!(render_size(1024), "1.0 KiB");
        assert_eq!(render_size(1025), "1.0 KiB");
        assert_eq!(render_size(1024 * 1024 + 1), "1024.0 KiB");
        assert_eq!(render_size(2 * 1024 * 1024), "2.0 MiB");
        assert_eq!(render_size(1536 * 1024 * 1024), "1.5 GiB");
    }
}
