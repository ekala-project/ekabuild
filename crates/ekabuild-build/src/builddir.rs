//! The build directory (WP6, `docs/m3-design.md` §4.2 "Host-side layout").
//!
//! Upstream `UnixDerivationBuilderImpl::startBuild` and `cleanupBuild`
//! (`nix:src/libstore/unix/build/unix-derivation-builder.cc:240-270,970-1000`):
//! `topTmpDir = createTempDir(build-dir, "nix", 0700)`, named
//! `nix-<pid>-<counter>` (`makeTempPath`, `nix:src/libutil/file-system.cc:547-554`);
//! on cleanup it is `chmod 0000`ed (against fd smuggling) and deleted,
//! unless the build failed with `keep-failed` (not for builtins, whose
//! directory may hold netrc credentials), where it becomes 0755.
//!
//! Unlike upstream, which keeps using `topTmpDir` by path, the directory is
//! held open from its creation on and the daemon only works beneath that fd
//! (concern 290): a build root writable by someone else cannot redirect a
//! chmod, chown, bind mount or delete to another directory.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use crate::register::{magenta, path_fmt};

/// `makeTempPath`'s counter (upstream starts it at a random value).
static COUNTER: AtomicU32 = AtomicU32::new(0);

fn next_counter() -> u32 {
    // Seeded from the clock once, as upstream seeds from `random_device`.
    if COUNTER.load(Ordering::Relaxed) == 0 {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() | 1)
            .unwrap_or(1);
        let _ = COUNTER.compare_exchange(0, seed, Ordering::Relaxed, Ordering::Relaxed);
    }
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// A directory, never through a symlink at the last component.
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn with_context(e: impl Into<io::Error>, what: impl FnOnce(&io::Error) -> String) -> io::Error {
    let e = e.into();
    io::Error::new(e.kind(), what(&e))
}

/// Upstream's `checkNotWorldWritable`
/// (`nix:src/libstore/unix/build/unix-derivation-builder.cc:228-240`), which
/// `startBuild` applies to `build-dir`, after creating it, when builds run
/// as other uids (`if (buildUser)`; here: a subordinate uid): `path` and
/// every ancestor up to `/` are `lstat`ed and none may have `S_IWOTH`. A
/// symlink anywhere on the way (mode 0777) fails, and so does a sticky
/// world-writable directory such as `/tmp`, as upstream tests the bit alone.
/// Otherwise another user could rename the daemon's build directory aside
/// and plant a symlink at its name (concern 290).
pub fn check_not_world_writable(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    for p in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        let st = std::fs::symlink_metadata(p).map_err(|e| {
            with_context(e, |e| {
                format!("getting status of {}: {e}", magenta(path_fmt(p.display())))
            })
        })?;
        if st.mode() & 0o002 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "Path {} is world-writable or a symlink. That's not allowed for security.",
                    magenta(path_fmt(p.display()))
                ),
            ));
        }
    }
    Ok(())
}

/// A build's `topTmpDir`. Deleted on drop unless [`BuildDir::keep`] or
/// [`BuildDir::cleanup`] ran.
///
/// Held open from its creation on; everything the daemon does in it goes
/// through that fd (`*at` calls that follow no symlink). Its path is only
/// shown, given to an unsandboxed builder as `TMPDIR`, and handed to the
/// sandbox helper together with its identity ([`Self::identity`]), which
/// the helper checks before it chowns or bind-mounts anything in it.
#[derive(Debug)]
pub struct BuildDir {
    top: PathBuf,
    /// The build root, opened when `top` was created in it.
    root: OwnedFd,
    /// `top`'s name in `root`.
    name: OsString,
    /// `top` itself.
    fd: OwnedFd,
    dev: u64,
    ino: u64,
    done: bool,
}

impl BuildDir {
    /// Create `<build_dir>/nix-<pid>-<n>` with mode 0700, creating
    /// `build_dir` (and its parents) first, as upstream's `createDirs`.
    /// `other_uids`: the build runs as another uid (a subordinate one), so a
    /// world-writable build root is refused first, as upstream does with
    /// build users ([`check_not_world_writable`]).
    pub fn create(build_dir: &Path, other_uids: bool) -> io::Result<Self> {
        std::fs::create_dir_all(build_dir).map_err(|e| {
            with_context(e, |e| {
                format!("creating directory \"{}\": {e}", build_dir.display())
            })
        })?;
        if other_uids {
            check_not_world_writable(build_dir)?;
        }
        let root = rustix::fs::open(
            build_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            with_context(e, |e| {
                format!("opening directory \"{}\": {e}", build_dir.display())
            })
        })?;
        let euid = rustix::process::geteuid().as_raw();
        loop {
            let name = OsString::from(format!("nix-{}-{}", std::process::id(), next_counter()));
            let top = build_dir.join(&name);
            let created = rustix::fs::mkdirat(&root, &name, Mode::from_raw_mode(0o700))
                .and_then(|()| rustix::fs::openat(&root, &name, DIR_FLAGS, Mode::empty()));
            let fd = match created {
                Ok(fd) => fd,
                Err(rustix::io::Errno::EXIST) => continue,
                Err(e) => {
                    return Err(with_context(e, |e| {
                        format!("creating directory \"{}\": {e}", top.display())
                    }));
                }
            };
            // What was opened is the directory just made (ours, no access
            // for others), not something swapped in between.
            let st = rustix::fs::fstat(&fd)?;
            if st.st_uid != euid || st.st_mode & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "build directory \"{}\" was replaced while it was created",
                        top.display()
                    ),
                ));
            }
            return Ok(Self {
                top,
                root,
                name,
                fd,
                dev: st.st_dev,
                ino: st.st_ino,
                done: false,
            });
        }
    }

    /// `topTmpDir`.
    pub fn top(&self) -> &Path {
        &self.top
    }

    /// `topTmpDir`, open.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// The directory's path, device and inode, for the sandbox helper,
    /// which opens the path and refuses any other directory.
    pub fn identity(&self) -> ekabuild_sandbox::DirIdentity {
        ekabuild_sandbox::DirIdentity {
            path: self.top.clone(),
            dev: self.dev,
            ino: self.ino,
        }
    }

    /// `dir` (`top` or below it) relative to `top`.
    fn rel<'a>(&self, dir: &'a Path) -> io::Result<&'a Path> {
        dir.strip_prefix(&self.top).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "\"{}\" is not in the build directory \"{}\"",
                    dir.display(),
                    self.top.display()
                ),
            )
        })
    }

    /// Open the directory `dir` (`top` or below it) through the held fd,
    /// following no symlink.
    pub fn open_dir(&self, dir: &Path) -> io::Result<OwnedFd> {
        let rel = self.rel(dir)?;
        ekabuild_store::open_dir_beneath(self.fd.as_fd(), rel.as_os_str().as_bytes())
            .map_err(|e| with_context(e, |e| format!("opening \"{}\": {e}", dir.display())))
    }

    /// `path` (`top` or below it) as a path through the held fd
    /// (`/proc/self/fd/<n>/<rel>`), for interfaces that only take a path
    /// (binding a unix socket). Valid while `self` lives.
    pub fn fd_path(&self, path: &Path) -> io::Result<PathBuf> {
        let rel = self.rel(path)?;
        Ok(PathBuf::from(format!("/proc/self/fd/{}", self.fd.as_raw_fd())).join(rel))
    }

    /// Create the directory `dir` (mode 0700) below `top`, in its parent
    /// opened through the held fd.
    pub fn create_dir(&self, dir: &Path) -> io::Result<()> {
        let err = |e: io::Error| {
            with_context(e, |e| {
                format!("creating directory \"{}\": {e}", dir.display())
            })
        };
        let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
            return Err(err(io::ErrorKind::InvalidInput.into()));
        };
        let pfd = self.open_dir(parent).map_err(err)?;
        rustix::fs::mkdirat(&pfd, name, Mode::from_raw_mode(0o700)).map_err(|e| err(e.into()))
    }

    /// Write an extra file (`.attrs.json`, `passAsFile`, …) into `dir`
    /// (`tmpDir`: `top` or below it): created exclusively, mode 0666 minus
    /// the umask, as upstream's `writeBuilderFile` (`O_EXCL|O_NOFOLLOW`).
    pub fn write_file(&self, dir: &Path, name: &str, contents: &[u8]) -> io::Result<()> {
        use std::io::Write;
        if name.contains('/') || name == "." || name == ".." || name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid file name '{name}' in the build directory"),
            ));
        }
        let path = dir.join(name);
        let err = |e: io::Error| {
            with_context(e, |e| format!("creating file \"{}\": {e}", path.display()))
        };
        let dfd = self.open_dir(dir).map_err(err)?;
        let fd = rustix::fs::openat(
            &dfd,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o666),
        )
        .map_err(|e| err(e.into()))?;
        std::fs::File::from(fd).write_all(contents)
    }

    /// `keep-failed`: leave the directory, readable (0755) as upstream.
    /// `tmp_dir` is the builder's directory inside it, if different.
    /// Returns the path to report (`tmpDir`).
    pub fn keep(mut self, tmp_dir: &Path) -> PathBuf {
        self.done = true;
        let _ = rustix::fs::fchmod(&self.fd, Mode::from_raw_mode(0o755));
        if tmp_dir != self.top
            && let Ok(fd) = self.open_dir(tmp_dir)
        {
            let _ = rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o755));
        }
        tmp_dir.to_owned()
    }

    /// `chmod 0000` the directory, then delete it.
    pub fn cleanup(mut self) -> io::Result<()> {
        self.done = true;
        self.remove()
    }

    /// [`Self::cleanup`] for a build that ran as a subordinate uid (M7a):
    /// if the helper did not hand everything back (it was killed), the
    /// daemon cannot delete the slot's files, so `reclaim` hands them back
    /// first and the delete is retried.
    pub fn cleanup_with(mut self, reclaim: Option<&crate::uids::Reclaim>) -> Result<(), String> {
        self.done = true;
        crate::uids::Reclaim::remove_with(reclaim, &self.top, |_| self.remove())
    }

    /// [`Self::keep`] for a build that ran as a subordinate uid: the kept
    /// tree is first handed back to the daemon (a no-op after a normal
    /// hand-back), so it is the daemon's to read and delete later.
    pub fn keep_with(self, tmp_dir: &Path, reclaim: Option<&crate::uids::Reclaim>) -> PathBuf {
        if let Some(r) = reclaim
            && let Err(e) = r.run(&[&self.top])
        {
            tracing::warn!("keeping {}: {e}", self.top.display());
        }
        self.keep(tmp_dir)
    }

    /// `chmod 0000` (then 0700) the held directory, empty it through its
    /// fd, and remove its name from the build root only if that name is
    /// still this directory. Follows no symlink: one planted at its name,
    /// or inside it, is removed (or left) itself, never its target.
    fn remove(&self) -> io::Result<()> {
        let _ = rustix::fs::fchmod(&self.fd, Mode::empty());
        rustix::fs::fchmod(&self.fd, Mode::from_raw_mode(0o700))?;
        clear_dir(self.fd.as_fd(), 0).map_err(|e| {
            with_context(e, |e| format!("deleting \"{}\": {e}", self.top.display()))
        })?;
        match rustix::fs::statat(&self.root, &self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if st.st_dev == self.dev && st.st_ino == self.ino => {
                match rustix::fs::unlinkat(&self.root, &self.name, AtFlags::REMOVEDIR) {
                    Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
                    Err(e) => Err(e.into()),
                }
            }
            Ok(_) | Err(rustix::io::Errno::NOENT) => {
                // Renamed away (and perhaps replaced) by someone who can
                // write the build root: emptied, but its name is not ours.
                tracing::warn!(
                    "build directory \"{}\" was moved during the build; its empty directory is left",
                    self.top.display()
                );
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }
}

impl Drop for BuildDir {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.remove();
        }
    }
}

/// What [`sweep_stale`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepReport {
    /// Leftover build directories deleted.
    pub removed: Vec<PathBuf>,
    /// `keep-failed` directories (0755), left alone.
    pub kept: Vec<PathBuf>,
    /// Leftovers that could not be deleted or handed back, with the error.
    pub failed: Vec<(PathBuf, String)>,
}

/// The startup sweep (concern 192): build directories
/// `<build_root>/nix-<pid>-<n>` left by a daemon process that is gone (one
/// killed together with its sandbox helpers, whose slot-owned files the
/// hand-back never reached). Each is the daemon's own (owner = our euid),
/// named by a pid other than ours with no `/proc/<pid>` (a live process,
/// e.g. another `--stdio` session on the same state, may still use it; a
/// reused pid only defers the sweep). A 0700 (or 0000, cut short in
/// cleanup) one is deleted, handing slot-owned entries back through
/// `reclaim` first if the delete fails; a 0755 one was kept by
/// `keep-failed` and stays (`keep_with` handed it back before the
/// `chmod`). Anything else (other owners, e.g. a C++ daemon's, other names)
/// is left alone. Upstream never sweeps: its root daemon can delete what
/// its build users leave, so the directories just leak until removed.
pub fn sweep_stale(
    build_root: &Path,
    proc_dir: &Path,
    reclaim: Option<&crate::uids::Reclaim>,
) -> SweepReport {
    use std::os::unix::fs::MetadataExt;
    let mut report = SweepReport::default();
    let Ok(entries) = std::fs::read_dir(build_root) else {
        return report;
    };
    let me = std::process::id();
    let euid = rustix::process::geteuid().as_raw();
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(stale_build_dir_pid) else {
            continue;
        };
        if pid == me || proc_dir.join(pid.to_string()).exists() {
            continue;
        }
        let path = e.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || meta.uid() != euid {
            continue;
        }
        if meta.mode() & 0o777 == 0o755 {
            report.kept.push(path);
            continue;
        }
        match crate::uids::Reclaim::remove_with(reclaim, &path, remove) {
            Ok(()) => report.removed.push(path),
            Err(err) => report.failed.push((path, err)),
        }
    }
    report
}

/// The pid of a `nix-<pid>-<counter>` name, if it is one.
fn stale_build_dir_pid(name: &str) -> Option<u32> {
    let (pid, counter) = name.strip_prefix("nix-")?.split_once('-')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (digits(pid) && digits(counter)).then(|| pid.parse().ok())?
}

/// `chmod 0000` then `deletePath` of the leftover directory `path`,
/// following no symlink: it is opened in its parent without following a
/// symlink at its name and emptied through that fd ([`clear_dir`]).
fn remove(path: &Path) -> io::Result<()> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let pfd = rustix::fs::open(parent, DIR_FLAGS, Mode::empty())?;
    let fd = match open_dir_writable(pfd.as_fd(), name.as_bytes()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let _ = rustix::fs::fchmod(&fd, Mode::empty());
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o700))?;
    clear_dir(fd.as_fd(), 0)?;
    match rustix::fs::unlinkat(&pfd, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Open the directory `name` in `dir` (never a symlink there), first
/// giving it `u+rwx` if it lacks any of them (the builder may have left it
/// 0000 or read-only), so that its entries can be listed and deleted. The
/// mode is changed through an `O_PATH` fd of the directory itself
/// (`chmod` of `/proc/self/fd/<n>`, as glibc's `fchmodat` with
/// `AT_SYMLINK_NOFOLLOW`), never by name.
fn open_dir_writable(dir: BorrowedFd<'_>, name: &[u8]) -> rustix::io::Result<OwnedFd> {
    let p = rustix::fs::openat(
        dir,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let st = rustix::fs::fstat(&p)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(rustix::io::Errno::NOTDIR);
    }
    if st.st_mode & 0o700 != 0o700 {
        rustix::fs::chmod(
            format!("/proc/self/fd/{}", p.as_raw_fd()),
            Mode::from_raw_mode((st.st_mode & 0o7777) | 0o700),
        )?;
    }
    rustix::fs::openat(&p, ".", DIR_FLAGS, Mode::empty())
}

/// Deeper than any sane build tree; a guard against fd exhaustion.
const MAX_DEPTH: usize = 1024;

/// Delete everything in the directory `dir`, following no symlink: each
/// subdirectory is opened `O_NOFOLLOW` beneath its parent
/// ([`open_dir_writable`]), emptied and removed; anything else (a symlink
/// included) is unlinked.
fn clear_dir(dir: BorrowedFd<'_>, depth: usize) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other("directory tree nested too deeply"));
    }
    let mut names = Vec::new();
    for e in rustix::fs::Dir::read_from(dir)? {
        let e = e?;
        let name = e.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    }
    for name in names {
        let st = match rustix::fs::statat(dir, name.as_slice(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(e) => return Err(e.into()),
        };
        if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
            let sub = open_dir_writable(dir, &name)?;
            clear_dir(sub.as_fd(), depth + 1)?;
            drop(sub);
            rustix::fs::unlinkat(dir, name.as_slice(), AtFlags::REMOVEDIR)?;
        } else {
            rustix::fs::unlinkat(dir, name.as_slice(), AtFlags::empty())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn sweep_stale_leftovers() {
        let root = tempfile::tempdir().unwrap();
        let bd = root.path().join("builds");
        let proc_dir = root.path().join("proc");
        std::fs::create_dir_all(proc_dir.join("4242")).unwrap();
        std::fs::create_dir_all(&bd).unwrap();
        let mk = |name: &str, mode: u32| {
            let p = bd.join(name);
            std::fs::create_dir(&p).unwrap();
            std::fs::create_dir(p.join("build")).unwrap();
            std::fs::write(p.join("build/f"), "x").unwrap();
            std::fs::set_permissions(p.join("build"), std::fs::Permissions::from_mode(0o500))
                .unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            p
        };
        let dead = mk("nix-999999999-1", 0o700);
        let cut = mk("nix-999999998-7", 0o000);
        let kept = mk("nix-999999997-2", 0o755);
        let live = mk("nix-4242-3", 0o700);
        let ours = BuildDir::create(&bd, false).unwrap();
        let other = mk("nix-build-x", 0o700);
        std::fs::write(bd.join("nix-999999996-1"), "a file").unwrap();

        let r = sweep_stale(&bd, &proc_dir, None);
        assert_eq!(r.failed, Vec::new());
        let mut removed = r.removed.clone();
        removed.sort();
        assert_eq!(removed, vec![cut.clone(), dead.clone()]);
        assert_eq!(r.kept, vec![kept.clone()]);
        assert!(!dead.exists() && !cut.exists());
        assert!(kept.join("build/f").exists());
        assert!(live.exists() && ours.top().exists() && other.exists());
        assert!(bd.join("nix-999999996-1").exists());
        assert_eq!(stale_build_dir_pid("nix-12-3"), Some(12));
        assert_eq!(stale_build_dir_pid("nix-12-"), None);
        assert_eq!(stale_build_dir_pid("nix-a-1"), None);
        for p in [&live, &other] {
            std::fs::set_permissions(p.join("build"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        std::fs::set_permissions(kept.join("build"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }

    #[test]
    fn create_keep_cleanup() {
        let root = tempfile::tempdir().unwrap();
        let bd = root.path().join("builds");
        let d = BuildDir::create(&bd, false).unwrap();
        let top = d.top().to_owned();
        let name = top.file_name().unwrap().to_str().unwrap().to_owned();
        assert!(name.starts_with(&format!("nix-{}-", std::process::id())));
        assert_eq!(mode(&top), 0o700);
        d.write_file(&top, "a", b"x").unwrap();
        assert!(d.write_file(&top, "a", b"y").is_err());
        assert!(d.write_file(&top, "../b", b"y").is_err());
        d.create_dir(&top.join("build")).unwrap();
        d.write_file(&top.join("build"), "c", b"z").unwrap();
        assert_eq!(std::fs::read(top.join("build/c")).unwrap(), b"z");
        assert!(
            d.write_file(&root.path().join("elsewhere"), "c", b"z")
                .is_err()
        );
        std::fs::create_dir(top.join("ro")).unwrap();
        std::fs::write(top.join("ro/f"), "f").unwrap();
        std::fs::set_permissions(top.join("ro"), std::fs::Permissions::from_mode(0o500)).unwrap();
        d.cleanup().unwrap();
        assert!(!top.exists());

        let d = BuildDir::create(&bd, false).unwrap();
        let top = d.top().to_owned();
        d.create_dir(&top.join("build")).unwrap();
        assert_eq!(d.keep(&top.join("build")), top.join("build"));
        assert_eq!(mode(&top), 0o755);
        assert_eq!(mode(&top.join("build")), 0o755);

        let d = BuildDir::create(&bd, false).unwrap();
        let top = d.top().to_owned();
        drop(d);
        assert!(!top.exists());
    }

    /// A directory the attacker wants chmodded or emptied: 0755 with a file
    /// and a read-only subdirectory.
    fn canary(at: &Path) -> PathBuf {
        let c = at.join("canary");
        std::fs::create_dir(&c).unwrap();
        std::fs::write(c.join("f"), "keep").unwrap();
        std::fs::create_dir(c.join("ro")).unwrap();
        std::fs::set_permissions(c.join("ro"), std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o755)).unwrap();
        c
    }

    fn canary_intact(c: &Path) {
        assert_eq!(mode(c), 0o755);
        assert_eq!(mode(&c.join("ro")), 0o555);
        assert_eq!(std::fs::read(c.join("f")).unwrap(), b"keep");
    }

    /// Concern 290: someone who can write the build root renames the build
    /// directory aside and plants a symlink to another directory at its
    /// name. Writing files, keeping and cleaning up must reach neither the
    /// symlink's target nor go through the symlink.
    #[test]
    fn swapped_for_a_symlink() {
        let root = tempfile::tempdir().unwrap();
        let c = canary(root.path());
        let bd = root.path().join("builds");

        // Cleanup.
        let d = BuildDir::create(&bd, false).unwrap();
        let top = d.top().to_owned();
        d.create_dir(&top.join("build")).unwrap();
        d.write_file(&top.join("build"), "f", b"x").unwrap();
        let aside = bd.join("aside");
        std::fs::rename(&top, &aside).unwrap();
        std::os::unix::fs::symlink(&c, &top).unwrap();
        // Writes still land in the real directory.
        d.write_file(&top.join("build"), "g", b"y").unwrap();
        assert!(aside.join("build/g").exists() && !c.join("build").exists());
        d.cleanup().unwrap();
        canary_intact(&c);
        // The symlink is left, the moved directory emptied.
        assert!(std::fs::symlink_metadata(&top).unwrap().is_symlink());
        assert_eq!(std::fs::read_dir(&aside).unwrap().count(), 0);
        std::fs::remove_file(&top).unwrap();

        // Drop.
        let d = BuildDir::create(&bd, false).unwrap();
        let top = d.top().to_owned();
        std::fs::rename(&top, bd.join("aside2")).unwrap();
        std::os::unix::fs::symlink(&c, &top).unwrap();
        drop(d);
        canary_intact(&c);
        std::fs::remove_file(&top).unwrap();

        // keep-failed: the real directory becomes 0755, not the target.
        std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o700)).unwrap();
        let d = BuildDir::create(&bd, false).unwrap();
        let top = d.top().to_owned();
        std::fs::rename(&top, bd.join("aside3")).unwrap();
        std::os::unix::fs::symlink(&c, &top).unwrap();
        d.keep(&top);
        assert_eq!(mode(&c), 0o700);
        assert_eq!(mode(&bd.join("aside3")), 0o755);
        std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o755)).unwrap();
        canary_intact(&c);
    }

    /// Symlinks the builder left inside its directory are deleted, never
    /// followed, and their targets keep their modes.
    #[test]
    fn symlinks_inside_are_not_followed() {
        let root = tempfile::tempdir().unwrap();
        let c = canary(root.path());
        let d = BuildDir::create(&root.path().join("builds"), false).unwrap();
        let top = d.top().to_owned();
        std::fs::create_dir(top.join("sub")).unwrap();
        std::os::unix::fs::symlink(&c, top.join("link")).unwrap();
        std::os::unix::fs::symlink(&c, top.join("sub/link")).unwrap();
        std::os::unix::fs::symlink(c.join("ro"), top.join("ro")).unwrap();
        std::fs::set_permissions(top.join("sub"), std::fs::Permissions::from_mode(0o000)).unwrap();
        d.cleanup().unwrap();
        assert!(!top.exists());
        canary_intact(&c);
    }

    /// The leftover sweep's delete does not follow a symlink at the
    /// directory's name either.
    #[test]
    fn remove_does_not_follow() {
        let root = tempfile::tempdir().unwrap();
        let c = canary(root.path());
        let link = root.path().join("nix-1-1");
        std::os::unix::fs::symlink(&c, &link).unwrap();
        assert!(remove(&link).is_err());
        canary_intact(&c);
    }

    /// Upstream's `checkNotWorldWritable`: refused with build users only.
    #[test]
    fn world_writable_build_root() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let ok = root.path().join("ok");
        // `$TMPDIR` is usually below `/tmp` (1777), which upstream refuses
        // too: only check acceptance where the ancestors allow it.
        let ancestors_ok = check_not_world_writable(root.path()).is_ok();
        if ancestors_ok {
            assert!(BuildDir::create(&ok, true).is_ok());
        } else {
            std::fs::create_dir(&ok).unwrap();
        }

        let ww = root.path().join("ww");
        std::fs::create_dir(&ww).unwrap();
        std::fs::set_permissions(&ww, std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = BuildDir::create(&ww, true).unwrap_err().to_string();
        assert_eq!(
            e,
            format!(
                "Path {} is world-writable or a symlink. That's not allowed for security.",
                magenta(path_fmt(ww.display()))
            )
        );
        // An ancestor counts, and so does the sticky bit's directory.
        let below = ww.join("a/b");
        let e = BuildDir::create(&below, true).unwrap_err().to_string();
        assert!(e.contains(&path_fmt(ww.display())), "{e}");
        std::fs::set_permissions(&ww, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(BuildDir::create(&ww, true).is_err());
        // Without other uids, as upstream without build users: accepted.
        assert!(BuildDir::create(&ww, false).is_ok());

        // A symlink (mode 0777) on the way.
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&ok, &link).unwrap();
        let e = BuildDir::create(&link, true).unwrap_err().to_string();
        assert!(e.contains("is world-writable or a symlink"), "{e}");
        assert!(BuildDir::create(&link, false).is_ok());
        std::fs::set_permissions(&ww, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}
