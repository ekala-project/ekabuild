//! The build directory (WP6, `docs/m3-design.md` §4.2 "Host-side layout").
//!
//! Upstream `UnixDerivationBuilderImpl::startBuild` and `cleanupBuild`
//! (`nix:src/libstore/unix/build/unix-derivation-builder.cc:240-270,970-1000`):
//! `topTmpDir = createTempDir(build-dir, "nix", 0700)`, named
//! `nix-<pid>-<counter>` (`makeTempPath`, `nix:src/libutil/file-system.cc:547-554`);
//! on cleanup it is `chmod 0000`ed (against fd smuggling) and deleted,
//! unless the build failed with `keep-failed` (not for builtins, whose
//! directory may hold netrc credentials), where it becomes 0755.

use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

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

/// A build's `topTmpDir`. Deleted on drop unless [`BuildDir::keep`] or
/// [`BuildDir::cleanup`] ran.
#[derive(Debug)]
pub struct BuildDir {
    top: PathBuf,
    done: bool,
}

impl BuildDir {
    /// Create `<build_dir>/nix-<pid>-<n>` with mode 0700, creating
    /// `build_dir` (and its parents) first, as upstream's `createDirs`.
    pub fn create(build_dir: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(build_dir).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("creating directory \"{}\": {e}", build_dir.display()),
            )
        })?;
        loop {
            let top = build_dir.join(format!("nix-{}-{}", std::process::id(), next_counter()));
            match std::fs::DirBuilder::new().mode(0o700).create(&top) {
                Ok(()) => return Ok(Self { top, done: false }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("creating directory \"{}\": {e}", top.display()),
                    ));
                }
            }
        }
    }

    /// `topTmpDir`.
    pub fn top(&self) -> &Path {
        &self.top
    }

    /// Write an extra file (`.attrs.json`, `passAsFile`, …) into `dir`
    /// (`tmpDir`): created exclusively, mode 0666 minus the umask, as
    /// upstream's `writeBuilderFile` (`O_EXCL|O_NOFOLLOW`).
    pub fn write_file(dir: &Path, name: &str, contents: &[u8]) -> io::Result<()> {
        use std::io::Write;
        if name.contains('/') || name == "." || name == ".." || name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid file name '{name}' in the build directory"),
            ));
        }
        let path = dir.join(name);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o666)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("creating file \"{}\": {e}", path.display()),
                )
            })?;
        f.write_all(contents)
    }

    /// `keep-failed`: leave the directory, readable (0755) as upstream.
    /// `tmp_dir` is the builder's directory inside it, if different.
    /// Returns the path to report (`tmpDir`).
    pub fn keep(mut self, tmp_dir: &Path) -> PathBuf {
        self.done = true;
        let _ = std::fs::set_permissions(&self.top, std::fs::Permissions::from_mode(0o755));
        if tmp_dir != self.top {
            let _ = std::fs::set_permissions(tmp_dir, std::fs::Permissions::from_mode(0o755));
        }
        tmp_dir.to_owned()
    }

    /// `chmod 0000` the directory, then delete it.
    pub fn cleanup(mut self) -> io::Result<()> {
        self.done = true;
        remove(&self.top)
    }

    /// [`Self::cleanup`] for a build that ran as a subordinate uid (M7a):
    /// if the helper did not hand everything back (it was killed), the
    /// daemon cannot delete the slot's files, so `reclaim` hands them back
    /// first and the delete is retried.
    pub fn cleanup_with(mut self, reclaim: Option<&crate::uids::Reclaim>) -> Result<(), String> {
        self.done = true;
        crate::uids::Reclaim::remove_with(reclaim, &self.top, remove)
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
}

impl Drop for BuildDir {
    fn drop(&mut self) {
        if !self.done {
            let _ = remove(&self.top);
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

/// `chmod 0000` then `deletePath`, making directories writable on the way
/// down (the builder may have left read-only ones).
fn remove(top: &Path) -> io::Result<()> {
    let _ = std::fs::set_permissions(top, std::fs::Permissions::from_mode(0o000));
    let _ = std::fs::set_permissions(top, std::fs::Permissions::from_mode(0o700));
    make_writable(top);
    match std::fs::remove_dir_all(top) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// `chmod u+rwx` every directory below `dir` (not following symlinks), so
/// that `remove_dir_all` can delete their entries.
fn make_writable(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            let p = e.path();
            if let Ok(m) = std::fs::symlink_metadata(&p) {
                let mode = m.permissions().mode();
                if mode & 0o700 != 0o700 {
                    let _ =
                        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode | 0o700));
                }
            }
            make_writable(&p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let ours = BuildDir::create(&bd).unwrap();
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
        let d = BuildDir::create(&bd).unwrap();
        let top = d.top().to_owned();
        let name = top.file_name().unwrap().to_str().unwrap().to_owned();
        assert!(name.starts_with(&format!("nix-{}-", std::process::id())));
        assert_eq!(
            std::fs::metadata(&top).unwrap().permissions().mode() & 0o777,
            0o700
        );
        BuildDir::write_file(&top, "a", b"x").unwrap();
        assert!(BuildDir::write_file(&top, "a", b"y").is_err());
        assert!(BuildDir::write_file(&top, "../b", b"y").is_err());
        std::fs::create_dir(top.join("ro")).unwrap();
        std::fs::write(top.join("ro/f"), "f").unwrap();
        std::fs::set_permissions(top.join("ro"), std::fs::Permissions::from_mode(0o500)).unwrap();
        d.cleanup().unwrap();
        assert!(!top.exists());

        let d = BuildDir::create(&bd).unwrap();
        let top = d.top().to_owned();
        assert_eq!(d.keep(&top), top);
        assert_eq!(
            std::fs::metadata(&top).unwrap().permissions().mode() & 0o777,
            0o755
        );

        let d = BuildDir::create(&bd).unwrap();
        let top = d.top().to_owned();
        drop(d);
        assert!(!top.exists());
    }
}
