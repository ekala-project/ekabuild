//! The GC trash: dead paths are renamed into a directory on the store's
//! file system and unlinked in the background, after `gc.lock` is
//! released (`research/coexistence.md` §6 row 14; Determinate #756 and
//! upstream PR #15829 are open drafts of the same idea; Decision 42 (j)).
//!
//! # Design
//!
//! - **Where.** `<ekabuild state>/gc-trash/`, never inside the store dir
//!   (coexistence policy: no non-store-path names in `/nix/store`, and a
//!   C++ GC must never see half-deleted trees). [`Trash::open`] refuses a
//!   directory on another file system than the real store dir (`st_dev`
//!   differs): a rename across file systems would copy, so the store
//!   backend then deletes in place, as before.
//! - **Order.** The store invalidates the path in its database first, then
//!   calls [`Trash::move_in`]: one `rename(2)` takes the tree out of the
//!   store dir. This is the same order, and the same crash window, as
//!   today's deletion (row first, then the tree): a path is never valid
//!   without its tree, and a tree in the trash never has a row.
//! - **Accounting.** `bytesFreed` is upstream's `deletePath` estimate
//!   (`nix:src/libutil/unix/file-system.cc`: `st_size` of every
//!   non-directory with a link count of 1 or 2), computed over the moved
//!   tree right after the rename. Upstream unlinks as it goes, so a file
//!   hard-linked from several dead paths (or twice within one) is counted
//!   once its *remaining* link count drops to 2. The trash keeps every
//!   link until the background unlink, so a run remembers how many links of
//!   each multiply linked inode it has moved and subtracts them: the total
//!   is exactly upstream's for the same deletion order. The `.links`
//!   cleanup at the end of the run uses the same adjustment
//!   ([`crate::fsutil::clean_links_dir_adjusted`]), so its "deleting unused
//!   links..." and "hard linking is currently saving" lines are upstream's
//!   too.
//! - **Background.** [`Trash::end_run`] starts a thread that unlinks every
//!   entry, in parallel (a few workers), and returns at once: the caller
//!   releases `gc.lock` and replies. The next run waits in
//!   [`Trash::begin_run`] until the trash is empty, so its accounting
//!   starts from real link counts.
//! - **Crash safety.** Entries left by a crash or a kill are invisible to
//!   every client (no row, not in the store dir) and are unlinked by
//!   [`Trash::empty_in_background`] when the daemon starts.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::{Condvar, Mutex};
use tracing::{debug, warn};

/// Links moved to the trash by the running GC, per `(st_dev, st_ino)` of
/// a multiply linked file.
pub type MovedLinks = HashMap<(u64, u64), u64>;

#[derive(Default)]
struct State {
    /// A background thread is unlinking the trash.
    emptying: bool,
    /// The running GC's moved links (between `begin_run` and `end_run`).
    run: Option<MovedLinks>,
}

/// The trash directory of one store (see the module docs).
pub struct Trash {
    dir: PathBuf,
    state: Mutex<State>,
    idle: Condvar,
    seq: AtomicU64,
    workers: usize,
}

impl std::fmt::Debug for Trash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Trash")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl Trash {
    /// Open (creating, mode 0700) the trash `dir` for the store whose real
    /// directory is `real_store_dir`. `None` if `dir` is on another file
    /// system (then the store deletes in place).
    pub fn open(dir: &Path, real_store_dir: &Path) -> io::Result<Option<Arc<Self>>> {
        fs::create_dir_all(dir)?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        let (a, b) = (fs::metadata(dir)?, fs::metadata(real_store_dir)?);
        if a.dev() != b.dev() {
            debug!(
                "GC trash '{}' is not on the file system of '{}': deleting in place",
                dir.display(),
                real_store_dir.display()
            );
            return Ok(None);
        }
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let workers = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 8));
        Ok(Some(Arc::new(Self {
            dir: dir.to_owned(),
            state: Mutex::new(State::default()),
            idle: Condvar::new(),
            seq: AtomicU64::new(seed),
            workers,
        })))
    }

    /// The trash directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether the trash holds nothing (and nothing is being unlinked).
    pub fn is_empty(&self) -> bool {
        !self.state.lock().emptying
            && fs::read_dir(&self.dir).map_or(true, |mut d| d.next().is_none())
    }

    /// Unlink whatever the trash holds (a crash's leftovers at start, or a
    /// finished run's paths) on a background thread. Returns at once; a
    /// no-op while already emptying.
    pub fn empty_in_background(self: &Arc<Self>) {
        {
            let mut st = self.state.lock();
            if st.emptying {
                return;
            }
            if fs::read_dir(&self.dir).map_or(true, |mut d| d.next().is_none()) {
                return;
            }
            st.emptying = true;
        }
        let me = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("gc-trash".into())
            .spawn(move || {
                me.empty_now();
                me.state.lock().emptying = false;
                me.idle.notify_all();
            });
        if let Err(e) = spawned {
            warn!("cannot start unlinking the GC trash: {e}; unlinking now");
            self.empty_now();
            self.state.lock().emptying = false;
            self.idle.notify_all();
        }
    }

    /// Unlink every entry, on up to `workers` threads. Errors are logged
    /// (the entry stays for the next pass).
    fn empty_now(&self) {
        let entries: Vec<PathBuf> = match fs::read_dir(&self.dir) {
            Ok(d) => d.filter_map(|e| e.ok().map(|e| e.path())).collect(),
            Err(e) => {
                warn!("reading the GC trash '{}': {e}", self.dir.display());
                return;
            }
        };
        if entries.is_empty() {
            return;
        }
        debug!("unlinking {} entries of the GC trash", entries.len());
        let queue = Mutex::new(entries);
        let workers = self.workers.min(queue.lock().len());
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    loop {
                        let Some(p) = queue.lock().pop() else { break };
                        if let Err(e) = crate::fsutil::delete_path(&p) {
                            warn!("unlinking '{}' in the GC trash: {e}", p.display());
                        }
                    }
                });
            }
        });
    }

    /// Block until no background unlink is running.
    pub fn wait_idle(&self) {
        let mut st = self.state.lock();
        while st.emptying {
            self.idle.wait(&mut st);
        }
    }

    /// Start a deleting GC run: wait for the previous run's (or a crash's)
    /// trash to be unlinked, so that link counts are real again, and start
    /// counting moved links.
    pub fn begin_run(self: &Arc<Self>) {
        // Leftovers nobody is unlinking yet (the start-up pass failed or
        // has not run) are unlinked first, too.
        self.empty_in_background();
        let mut st = self.state.lock();
        while st.emptying {
            self.idle.wait(&mut st);
        }
        st.run = Some(MovedLinks::new());
    }

    /// The running GC's moved links (for the `.links` cleanup).
    pub fn moved_links(&self) -> MovedLinks {
        self.state.lock().run.clone().unwrap_or_default()
    }

    /// End the run and unlink its trash in the background.
    pub fn end_run(self: &Arc<Self>) {
        self.state.lock().run = None;
        self.empty_in_background();
    }

    /// Move the store entry `path` (already invalidated) into the trash and
    /// return upstream's freed-bytes estimate for it (see the module docs).
    /// A missing path frees 0. On an error nothing was moved, or the entry
    /// is in the trash with its bytes uncounted; the caller deletes `path`
    /// in place, which frees what is left.
    pub fn move_in(&self, path: &Path) -> io::Result<u64> {
        let st = match fs::symlink_metadata(path) {
            Ok(st) => st,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        // Moving a directory to another parent rewrites its `..`: it needs
        // write permission on the directory itself (store paths are 0555).
        if st.is_dir() && st.mode() & 0o200 == 0 {
            fs::set_permissions(
                path,
                fs::Permissions::from_mode((st.mode() | 0o200) & 0o7777),
            )?;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let dest = self.dir.join(format!(
            "{}.{name}",
            self.seq.fetch_add(1, Ordering::Relaxed)
        ));
        fs::rename(path, &dest)?;
        let mut st = self.state.lock();
        let moved = st.run.get_or_insert_with(MovedLinks::new);
        let mut freed = 0;
        match count_tree(&dest, moved, &mut freed) {
            Ok(()) => Ok(freed),
            // Unreadable after the move: unlink it now instead, counting
            // as `deletePath` does.
            Err(e) => {
                debug!("counting '{}' in the GC trash: {e}", dest.display());
                drop(st);
                crate::fsutil::delete_path(&dest)
            }
        }
    }
}

/// Upstream's `deletePath` estimate over a tree that is not unlinked yet:
/// a file counts if its link count, less the links of it this run already
/// moved, is 1 or 2. Directories are made `u+rwx` where needed, as
/// `deletePath` does, so that they can be read now and unlinked later.
fn count_tree(path: &Path, moved: &mut MovedLinks, freed: &mut u64) -> io::Result<()> {
    let st = fs::symlink_metadata(path)?;
    if !st.is_dir() {
        let nlink = st.nlink();
        let gone = if nlink > 1 {
            let n = moved.entry((st.dev(), st.ino())).or_insert(0);
            let before = *n;
            *n += 1;
            before
        } else {
            0
        };
        if matches!(nlink.saturating_sub(gone), 1 | 2) {
            *freed += st.size();
        }
        return Ok(());
    }
    let mode = st.mode();
    if mode & 0o700 != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode((mode | 0o700) & 0o7777))?;
    }
    for entry in fs::read_dir(path)? {
        count_tree(&entry?.path(), moved, freed)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(root: &Path) {
        fs::create_dir_all(root.join("sub")).expect("mkdir");
        fs::write(root.join("a"), b"12345").expect("write");
        fs::write(root.join("sub/b"), b"123").expect("write");
        std::os::unix::fs::symlink("/nonexistent", root.join("l")).expect("symlink");
        fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o500)).expect("chmod");
        fs::set_permissions(root, fs::Permissions::from_mode(0o555)).expect("chmod");
    }

    #[test]
    fn counts_as_delete_path_and_unlinks_in_background() {
        let t = tempfile::tempdir().expect("tempdir");
        let store = t.path().join("store");
        fs::create_dir(&store).expect("mkdir");
        let trash = Trash::open(&t.path().join("trash"), &store)
            .expect("open")
            .expect("same fs");
        let (p, q) = (store.join("p"), store.join("q"));
        tree(&p);
        tree(&q);
        trash.begin_run();
        let moved = trash.move_in(&p).expect("move");
        assert!(!p.exists());
        let deleted = crate::fsutil::delete_path(&q).expect("delete");
        assert_eq!(moved, deleted);
        assert_eq!(trash.move_in(&store.join("missing")).expect("missing"), 0);
        assert!(!trash.is_empty());
        trash.end_run();
        trash.wait_idle();
        assert!(trash.is_empty());
    }

    /// Hard links shared between dead paths and `.links`: upstream counts
    /// a file once its remaining link count is 2.
    #[test]
    fn shared_links_count_as_upstream_sequential_deletion() {
        let t = tempfile::tempdir().expect("tempdir");
        let setup = |store: &Path| {
            fs::create_dir_all(store.join(".links")).expect("mkdir");
            for p in ["p", "q"] {
                fs::create_dir(store.join(p)).expect("mkdir");
            }
            fs::write(store.join(".links/x"), b"0123456789").expect("write");
            fs::hard_link(store.join(".links/x"), store.join("p/x")).expect("link");
            fs::hard_link(store.join(".links/x"), store.join("q/x")).expect("link");
            fs::hard_link(store.join(".links/x"), store.join("q/y")).expect("link");
        };
        let (s1, s2) = (t.path().join("s1"), t.path().join("s2"));
        setup(&s1);
        setup(&s2);
        let upstream: u64 = ["p", "q"]
            .iter()
            .map(|p| crate::fsutil::delete_path(&s1.join(p)).expect("delete"))
            .sum();
        let trash = Trash::open(&t.path().join("trash"), &s2)
            .expect("open")
            .expect("same fs");
        trash.begin_run();
        let ours: u64 = ["p", "q"]
            .iter()
            .map(|p| trash.move_in(&s2.join(p)).expect("move"))
            .sum();
        assert_eq!(ours, upstream);
        assert_eq!(upstream, 10, "q/y is the one at link count 2");
        // The `.links` entry is unused once the trash goes.
        let links =
            crate::fsutil::clean_links_dir_adjusted(&s2.join(".links"), &trash.moved_links())
                .expect("clean");
        assert_eq!(links.removed, 1);
        trash.end_run();
        trash.wait_idle();
        assert!(trash.is_empty());
    }

    /// A crash leaves entries in the trash; the next start unlinks them.
    #[test]
    fn leftovers_are_unlinked_at_start() {
        let t = tempfile::tempdir().expect("tempdir");
        let store = t.path().join("store");
        fs::create_dir(&store).expect("mkdir");
        let dir = t.path().join("trash");
        fs::create_dir(&dir).expect("mkdir");
        tree(&dir.join("7.leftover"));
        let trash = Trash::open(&dir, &store).expect("open").expect("same fs");
        assert!(!trash.is_empty());
        trash.empty_in_background();
        trash.wait_idle();
        assert!(trash.is_empty());
    }
}
