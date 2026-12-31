//! The fence: ekabuild holding Nix's `db/big-lock` exclusively (README
//! Decision 18, coexistence.md §3.3).
//!
//! Every C++ `LocalStore` takes `big-lock` shared in its constructor and
//! blocks if it cannot, printing `waiting for the big Nix store lock...`
//! (`nix:src/libstore/local-store.cc`, `LocalStore::LocalStore`; locking via
//! `nix:src/libstore/unix/pathlocks.cc`, `lockFile`). Holding it exclusively
//! therefore keeps every C++ store opener (root `store=auto`,
//! `NIX_REMOTE=local`, a stray daemon worker, `nix-collect-garbage`) out of
//! the store without corrupting anything.
//!
//! # Surviving restarts (systemd fd store)
//!
//! `flock` locks belong to the *open file description*, not to the process:
//! the lock persists as long as any fd referring to that description is
//! open. To keep the fence across ekabuild restarts and crashes:
//!
//! 1. Unit: `FileDescriptorStoreMax=8` and `FileDescriptorStorePreserve=restart`
//!    (kept across restarts and crash restarts, released by a stop, so a
//!    rollback to C++ Nix needs no manual step; concern 222).
//! 2. After [`Fence::acquire`], send the fd with
//!    `sd_pid_notify_with_fds(0, 0, "FDSTORE=1\nFDNAME=nix-big-lock", &fd, 1)`
//!    (borrow it via [`Fence::as_fd`]; the fence keeps owning its copy).
//! 3. On start, systemd passes stored fds from `SD_LISTEN_FDS_START` (3) with
//!    names in `$LISTEN_FDNAMES`. Take the one named `nix-big-lock` as an
//!    [`OwnedFd`] and call [`Fence::adopt`], which checks it still refers to
//!    the current `db/big-lock` inode and that the lock is (still) held.
//!
//! Sending the fd is out of scope for this crate. For a plain re-exec, call
//! [`Fence::into_owned_fd`], clear `FD_CLOEXEC`, and adopt the fd number in
//! the new image.

use std::fs::OpenOptions;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::FlockOperation;

use crate::mounts::Resolver;
use crate::{Error, LocalFileId, NixStateDir, Result};

/// An exclusive `flock` on `db/big-lock`, released when dropped (unless the
/// fd has been duplicated or handed over).
#[derive(Debug)]
pub struct Fence {
    fd: OwnedFd,
    path: PathBuf,
    file: LocalFileId,
}

impl Fence {
    /// Tries once, `LOCK_EX | LOCK_NB`. [`Error::Contended`] if any C++
    /// `LocalStore` (or another owner) holds the lock.
    ///
    /// The file must already exist (Nix creates it); this never creates it.
    pub fn try_acquire(state: &NixStateDir) -> Result<Self> {
        let path = state.big_lock();
        let fd = open_lock_file(&path)?;
        let file = file_id_of_fd(&fd, &path)?;
        try_lock_exclusive(&fd, &path)?;
        let fence = Self { fd, path, file };
        // The path may have been replaced between open and lock.
        fence.verify()?;
        Ok(fence)
    }

    /// Tries non-blocking first, then retries until `timeout` (`None`: wait
    /// forever). Polls with backoff rather than blocking in `flock`, so the
    /// wait is bounded and the fd is never stuck in the kernel.
    pub fn acquire(state: &NixStateDir, timeout: Option<Duration>) -> Result<Self> {
        let start = Instant::now();
        let mut delay = Duration::from_millis(5);
        loop {
            match Self::try_acquire(state) {
                Err(Error::Contended { path }) => {
                    let waited = start.elapsed();
                    if let Some(t) = timeout {
                        if waited >= t {
                            return Err(Error::Timeout { path, waited });
                        }
                        delay = delay.min(t - waited);
                    }
                    std::thread::sleep(delay);
                    delay = (delay * 2).min(Duration::from_millis(250));
                }
                other => return other,
            }
        }
    }

    /// Adopts an inherited fd (systemd fd store, re-exec).
    ///
    /// Checks that `fd` is a regular file whose identity matches the current
    /// `db/big-lock`, then (re)asserts `LOCK_EX | LOCK_NB` on it. If the fd's
    /// open file description already holds the lock this is a no-op; if it
    /// does not and someone else holds the lock, [`Error::Contended`].
    pub fn adopt(fd: OwnedFd, state: &NixStateDir) -> Result<Self> {
        let path = state.big_lock();
        let found = file_id_of_fd(&fd, &path)?;
        let expected = file_id_of_path(&path)?;
        if found.stat != expected.stat {
            return Err(Error::InodeMismatch {
                path,
                expected: expected.stat,
                found: found.stat,
            });
        }
        try_lock_exclusive(&fd, &path)?;
        Ok(Self {
            fd,
            path,
            file: found,
        })
    }

    /// Checks that `db/big-lock` still is the file we hold (nobody replaced
    /// or removed it: a new inode would not be fenced).
    pub fn verify(&self) -> Result<()> {
        let expected = file_id_of_path(&self.path)?;
        if expected.stat == self.file.stat {
            Ok(())
        } else {
            Err(Error::InodeMismatch {
                path: self.path.clone(),
                expected: expected.stat,
                found: self.file.stat,
            })
        }
    }

    /// The lock file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Identity of the locked file ([`LocalFileId::matches`] its
    /// `/proc/locks` entries).
    pub fn file_id(&self) -> LocalFileId {
        self.file
    }

    /// Hands the fd over without releasing the lock (e.g. to systemd's fd
    /// store, or across exec). The lock stays held while the fd, or any dup
    /// of it, is open.
    pub fn into_owned_fd(self) -> OwnedFd {
        self.fd
    }

    /// Releases the lock now (dropping the fence does the same, but this
    /// reports errors).
    pub fn release(self) -> Result<()> {
        rustix::fs::flock(&self.fd, FlockOperation::Unlock)
            .map_err(|e| Error::io("flock", &self.path, e.into()))
    }
}

impl AsFd for Fence {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

fn open_lock_file(path: &Path) -> Result<OwnedFd> {
    // Like upstream's `openLockFile`: O_RDWR | O_CLOEXEC (std sets CLOEXEC).
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| Error::io("open", path, e))?;
    Ok(OwnedFd::from(f))
}

fn file_id_of_fd(fd: &OwnedFd, path: &Path) -> Result<LocalFileId> {
    let info = Resolver::new()
        .fd(fd.as_fd())
        .map_err(|e| Error::io("fstat", path, e.into()))?;
    if info.file_type != rustix::fs::FileType::RegularFile {
        return Err(Error::NotRegularFile {
            path: path.to_owned(),
        });
    }
    Ok(info.id)
}

fn file_id_of_path(path: &Path) -> Result<LocalFileId> {
    let info = Resolver::new()
        .path(path, true)
        .map_err(|e| Error::io("stat", path, e.into()))?;
    Ok(info.id)
}

fn try_lock_exclusive(fd: &OwnedFd, path: &Path) -> Result<()> {
    match rustix::fs::flock(fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(Error::Contended {
            path: path.to_owned(),
        }),
        Err(e) => Err(Error::io("flock", path, e.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procfs::read_proc_locks;
    use std::fs::{self, File};
    use std::sync::mpsc;

    fn fake_state() -> (tempfile::TempDir, NixStateDir) {
        let tmp = tempfile::tempdir().unwrap();
        let state = NixStateDir::new(tmp.path().join("nix/var/nix"));
        fs::create_dir_all(state.db_dir()).unwrap();
        File::create(state.big_lock()).unwrap();
        (tmp, state)
    }

    /// What a C++ `LocalStore` does: a fresh open of big-lock, `LOCK_SH`.
    fn localstore_try_shared(state: &NixStateDir) -> rustix::io::Result<File> {
        let f = File::options()
            .read(true)
            .write(true)
            .open(state.big_lock())
            .unwrap();
        rustix::fs::flock(&f, FlockOperation::NonBlockingLockShared).map(|()| f)
    }

    #[test]
    fn shared_lock_fails_while_fenced() {
        let (_tmp, state) = fake_state();
        let fence = Fence::try_acquire(&state).unwrap();
        // Same process, other open file description: conflicts like another process.
        assert_eq!(
            localstore_try_shared(&state).err(),
            Some(rustix::io::Errno::WOULDBLOCK)
        );
        // And from another thread.
        let s2 = state.clone();
        let r = std::thread::spawn(move || localstore_try_shared(&s2).err())
            .join()
            .unwrap();
        assert_eq!(r, Some(rustix::io::Errno::WOULDBLOCK));

        // The fence is visible in /proc/locks as an exclusive FLOCK by us.
        let locks = read_proc_locks().unwrap();
        assert!(locks.iter().any(|l| fence.file_id().matches(&l.file)
            && l.exclusive
            && !l.blocked
            && l.pid == Some(std::process::id())));

        fence.release().unwrap();
        assert!(localstore_try_shared(&state).is_ok());
    }

    #[test]
    fn blocking_shared_lock_waits_for_fence() {
        let (_tmp, state) = fake_state();
        let fence = Fence::try_acquire(&state).unwrap();
        let (tx, rx) = mpsc::channel();
        let s2 = state.clone();
        let waiter = std::thread::spawn(move || {
            let f = File::options()
                .read(true)
                .write(true)
                .open(s2.big_lock())
                .unwrap();
            // Blocking LOCK_SH: upstream's fallback after "waiting for the big Nix store lock...".
            rustix::fs::flock(&f, FlockOperation::LockShared).unwrap();
            tx.send(()).unwrap();
        });
        // The waiter shows up as a blocked entry (once its thread has run:
        // polled, not a fixed sleep, as a loaded machine may take a while).
        let t0 = Instant::now();
        while !read_proc_locks()
            .unwrap()
            .iter()
            .any(|l| fence.file_id().matches(&l.file) && l.blocked && !l.exclusive)
        {
            assert!(t0.elapsed() < Duration::from_secs(60), "no blocked waiter");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            rx.recv_timeout(Duration::from_millis(100)).is_err(),
            "LOCK_SH got through the fence"
        );
        drop(fence);
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
        waiter.join().unwrap();
    }

    #[test]
    fn cannot_fence_while_shared_held() {
        let (_tmp, state) = fake_state();
        let shared = localstore_try_shared(&state).unwrap();
        assert!(matches!(
            Fence::try_acquire(&state),
            Err(Error::Contended { .. })
        ));
        let t0 = Instant::now();
        assert!(matches!(
            Fence::acquire(&state, Some(Duration::from_millis(100))),
            Err(Error::Timeout { .. })
        ));
        assert!(t0.elapsed() >= Duration::from_millis(100));

        // Released while we wait: acquisition succeeds.
        let s2 = state.clone();
        let h = std::thread::spawn(move || Fence::acquire(&s2, Some(Duration::from_secs(10))));
        std::thread::sleep(Duration::from_millis(50));
        drop(shared);
        let fence = h.join().unwrap().unwrap();
        fence.verify().unwrap();
    }

    #[test]
    fn missing_lock_file_is_not_created() {
        let tmp = tempfile::tempdir().unwrap();
        let state = NixStateDir::new(tmp.path());
        assert!(matches!(
            Fence::try_acquire(&state),
            Err(Error::Io { op: "open", .. })
        ));
        assert!(!state.big_lock().exists());
    }

    #[test]
    fn handover_and_adopt() {
        let (_tmp, state) = fake_state();
        let fence = Fence::try_acquire(&state).unwrap();
        let id = fence.file_id();
        // Simulate the fd store: systemd holds a dup, the process exits.
        let stored: OwnedFd = fence.as_fd().try_clone_to_owned().unwrap();
        drop(fence.into_owned_fd()); // our copy closes; the lock stays
        assert!(
            localstore_try_shared(&state).is_err(),
            "lock lost on handover"
        );

        let adopted = Fence::adopt(stored, &state).unwrap();
        assert_eq!(adopted.file_id(), id);
        assert!(localstore_try_shared(&state).is_err());
        drop(adopted);
        assert!(localstore_try_shared(&state).is_ok());
    }

    #[test]
    fn adopt_rejects_wrong_or_unlocked_fd() {
        let (tmp, state) = fake_state();
        // Wrong inode.
        let other = tmp.path().join("other");
        File::create(&other).unwrap();
        let fd = OwnedFd::from(File::open(&other).unwrap());
        assert!(matches!(
            Fence::adopt(fd, &state),
            Err(Error::InodeMismatch { .. })
        ));

        // Right inode, but the description holds no lock and a LocalStore does.
        let shared = localstore_try_shared(&state).unwrap();
        let fd = OwnedFd::from(File::open(state.big_lock()).unwrap());
        assert!(matches!(
            Fence::adopt(fd, &state),
            Err(Error::Contended { .. })
        ));
        drop(shared);

        // Unlocked fd with no contention: adopting takes the lock.
        let fd = OwnedFd::from(File::open(state.big_lock()).unwrap());
        let fence = Fence::adopt(fd, &state).unwrap();
        assert!(localstore_try_shared(&state).is_err());

        // The path is replaced under us: verify notices.
        fs::remove_file(state.big_lock()).unwrap();
        File::create(state.big_lock()).unwrap();
        assert!(matches!(fence.verify(), Err(Error::InodeMismatch { .. })));
    }

    #[test]
    fn adopt_rejects_directory() {
        let (_tmp, state) = fake_state();
        let fd = OwnedFd::from(File::open(state.db_dir()).unwrap());
        assert!(matches!(
            Fence::adopt(fd, &state),
            Err(Error::NotRegularFile { .. })
        ));
    }
}
