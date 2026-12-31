//! Materialisation: [`Store::materialise`].
//!
//! Follows `research/experiments/materialisation.md` (strategy "full":
//! decompress and write fresh files, in parallel) and roadmap §2.2:
//!
//! 1. **Stage** every path of the batch under a private, `flock`ed
//!    directory `<store_dir>/tmp-ekabuild-<pid>-<n>/<base name>`
//!    ([`crate::tmpdir`]): inside the store dir, so on its mount (a
//!    bind-mounted store, as on NixOS, makes any other directory a
//!    cross-mount `rename`), and named and locked so that neither GC
//!    deletes it. Directories are created per path while
//!    walking the CAS tree; then all regular files and symlinks of the
//!    batch are written in parallel (rayon) from verified CAS reads. Every
//!    operation inside the tree is dirfd-relative and never follows a
//!    symlink (`openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, or
//!    a per-component `openat` walk where seccomp refuses `openat2`;
//!    `O_NOFOLLOW`, `O_EXCL`).
//! 2. **Canonical metadata**, as Nix's `canonicalisePathMetaData`: files
//!    0444 (0555 if executable), directories 0555, mtime 1 on everything
//!    including symlinks (whose mode is not settable).
//! 3. **One `syncfs`** for the whole batch.
//! 4. **Publish** each path with `renameat2(RENAME_NOREPLACE)` into
//!    `<store_dir>/<base name>`. A top-level directory stays 0700 until it
//!    is renamed (Linux requires write permission on a directory to move
//!    it to a new parent, for its `..` entry), and gets 0555 and mtime 1
//!    right after. A second `syncfs` makes these metadata-only changes
//!    durable before the DB says so.
//! 5. **Mark** the published paths `materialised` in one durable DB batch,
//!    except a path referring to a path of the same call that did not
//!    become valid (its tree stays, present but invalid).
//!
//! Both `syncfs` calls are shared with concurrent materialisations and
//! commits on the same filesystem ([`crate::syncfs`]): a caller waits for
//! the first `syncfs` that starts after its own writes, never for one
//! already running.
//!
//! A crash anywhere leaves either an unlocked staging directory (removed by
//! the next GC, or before the next materialisation into that store dir)
//! or a published tree whose DB state is still cas-only.
//! The latter is *adopted* by the next materialisation of that path after
//! re-hashing it against its narHash; anything else in the way is a
//! conflict and is never replaced.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use ekabuild_core::StorePath;
use ekabuild_db::{Durability, PathState};
use ekabuild_nar::{NarHasher, NarWriter};
use ekacas::Node;
use parking_lot::Mutex;
use rayon::prelude::*;
use rustix::fs::{
    AtFlags, Mode, OFlags, RenameFlags, fchmod, futimens, mkdirat, openat, renameat_with, statat,
    symlinkat, utimensat,
};

use crate::error::{NarDigest, StoreError};
use crate::fsutil::{self, canonical_times};
use crate::store::{Store, node_from_root};
use crate::tmpdir::StoreTmpDir;
use crate::verify::dump_digest;

/// A path that could not be materialised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterialiseFailure {
    /// The path.
    pub path: StorePath,
    /// Why.
    pub reason: String,
}

/// The result of [`Store::materialise`].
#[derive(Debug, Clone, Default)]
pub struct MaterialiseReport {
    /// Paths newly written and published.
    pub materialised: Vec<StorePath>,
    /// Paths that were already materialised (DB state and tree present).
    pub already: Vec<StorePath>,
    /// Paths found already present in the store dir, verified against
    /// their narHash, and marked materialised.
    pub adopted: Vec<StorePath>,
    /// Paths that failed.
    pub failed: Vec<MaterialiseFailure>,
    /// Regular files written.
    pub files: u64,
    /// Bytes of file content written.
    pub bytes: u64,
    /// Symlinks created.
    pub symlinks: u64,
    /// Directories created.
    pub dirs: u64,
}

/// What a staged leaf is.
#[derive(Debug)]
enum LeafKind {
    File {
        digest: ekacas::BlobDigest,
        size: u64,
        executable: bool,
    },
    Symlink(Vec<u8>),
}

/// Most leaves of a single path staged without the thread pool.
const SMALL_LEAVES: usize = 64;

/// A file or symlink to create: `name` in the directory `parent`
/// (relative to the batch dir; empty for a top-level leaf).
#[derive(Debug)]
struct Leaf {
    path_idx: usize,
    parent: Vec<u8>,
    name: Vec<u8>,
    kind: LeafKind,
}

/// The staging plan of one path.
#[derive(Debug, Default)]
struct Plan {
    leaves: Vec<Leaf>,
    /// Directories below the root (relative to the batch dir), children
    /// before parents.
    dirs: Vec<Vec<u8>>,
    root_is_dir: bool,
}

/// What [`Store::stage_in`] staged.
#[derive(Debug, Default)]
pub(crate) struct Staged {
    /// Paths (by index) whose staging failed, and why.
    pub(crate) failures: HashMap<usize, String>,
    /// Whether each path's root is a directory.
    pub(crate) root_is_dir: Vec<bool>,
    /// With hashing ([`Store::stage_in`] given `render`): each path's NAR
    /// hash and size, computed from the very bytes staged (`None` if its
    /// staging failed).
    pub(crate) rendered: Vec<Option<NarDigest>>,
}

/// The last check of [`Store::stage_and_publish_checked`]: the indexes
/// that failed staging and, with hashing, each path's rendered NAR.
pub(crate) type BeforePublish<'a> =
    &'a mut dyn FnMut(&HashSet<usize>, &[Option<NarDigest>]) -> HashMap<usize, String>;

/// What staging one path while rendering its NAR wrote.
#[derive(Debug, Default)]
pub(crate) struct RenderCounts {
    files: u64,
    bytes: u64,
    symlinks: u64,
    dirs: u64,
}

/// The NAR sink of a staging render: SHA-256 and size only.
type HashSink = NarWriter<BufWriter<NarHasher<io::Sink>>>;

fn errno_io(e: rustix::io::Errno) -> io::Error {
    e.into()
}

fn join_rel(parent: &[u8], name: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(parent.len() + 1 + name.len());
    v.extend_from_slice(parent);
    if !parent.is_empty() {
        v.push(b'/');
    }
    v.extend_from_slice(name);
    v
}

fn open_subdir(dirfd: BorrowedFd<'_>, name: &[u8]) -> io::Result<OwnedFd> {
    Ok(openat(
        dirfd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

impl Store {
    /// Materialises `paths` (which must have content in the CAS) as real
    /// trees under `store_dir`, then marks them `materialised`. See the
    /// [module docs](self) for the procedure and crash behaviour.
    ///
    /// Per-path problems are reported in the result; only problems with
    /// the batch as a whole (staging or store dir unusable, DB failure)
    /// are errors.
    pub fn materialise(
        &self,
        paths: &[StorePath],
        store_dir: &Path,
    ) -> Result<MaterialiseReport, StoreError> {
        // No path becomes durably valid before a deferred add it may refer
        // to (`crate::writebehind`).
        self.write_behind().flush_completed()?;
        self.materialise_with(paths, store_dir, true)
    }

    /// [`materialise`](Self::materialise) for a deferred add
    /// ([`crate::writebehind`], after
    /// [`register_ingested_deferred`](Self::register_ingested_deferred)):
    /// the same procedure without its two `syncfs` calls, and the paths are
    /// marked valid in a relaxed write. The caller holds the paths'
    /// [`WriteBehindTicket`](crate::WriteBehindTicket)s until this returns.
    pub fn materialise_deferred(
        &self,
        paths: &[StorePath],
        store_dir: &Path,
    ) -> Result<MaterialiseReport, StoreError> {
        self.materialise_with(paths, store_dir, false)
    }

    fn materialise_with(
        &self,
        paths: &[StorePath],
        store_dir: &Path,
        sync: bool,
    ) -> Result<MaterialiseReport, StoreError> {
        self.check_writable_store_dir(store_dir)?;
        let mut report = MaterialiseReport::default();
        let store_fd = fsutil::open_dir(store_dir).map_err(StoreError::io("open", store_dir))?;
        self.sweep_staging_once(store_dir);

        // Classify.
        let mut todo: Vec<(StorePath, Node)> = Vec::new();
        let mut adopt: Vec<StorePath> = Vec::new();
        // The references of each path of this call, so that no path becomes
        // valid while a path of the same call it refers to does not.
        let mut refs: HashMap<StorePath, Vec<StorePath>> = HashMap::new();
        for p in paths {
            let fail = |reason: String| MaterialiseFailure {
                path: p.clone(),
                reason,
            };
            let Some(rec) = self.path_record(p)? else {
                report.failed.push(fail("not registered".into()));
                continue;
            };
            refs.insert(
                p.clone(),
                rec.info
                    .info
                    .references
                    .iter()
                    .filter(|r| *r != p)
                    .cloned()
                    .collect(),
            );
            let Some(root) = &rec.root else {
                report.failed.push(fail("no content in the CAS".into()));
                continue;
            };
            let exists = match statat(&store_fd, p.base_name(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => true,
                Err(rustix::io::Errno::NOENT) => false,
                Err(e) => {
                    report.failed.push(fail(format!("stat: {e}")));
                    continue;
                }
            };
            if exists {
                if rec.state == PathState::Materialised {
                    report.already.push(p.clone());
                    continue;
                }
                let want = NarDigest {
                    hash: rec.info.info.nar_hash.clone(),
                    size: rec.info.info.nar_size,
                };
                let target = store_dir.join(p.base_name());
                match dump_digest(&target) {
                    Ok(d) if d == want => {
                        if let Err(e) = canonicalise_root(store_fd.as_fd(), p.base_name()) {
                            report
                                .failed
                                .push(fail(format!("fixing existing root: {e}")));
                        } else {
                            adopt.push(p.clone());
                        }
                    }
                    Ok(d) => report.failed.push(fail(format!(
                        "{} already exists with different content ({d})",
                        target.display()
                    ))),
                    Err(e) => report.failed.push(fail(format!(
                        "{} already exists and cannot be hashed: {e}",
                        target.display()
                    ))),
                }
                continue;
            }
            match node_from_root(root) {
                Ok(n) => todo.push((p.clone(), n)),
                Err(e) => report.failed.push(fail(e.to_string())),
            }
        }

        let published = if todo.is_empty() {
            Vec::new()
        } else {
            self.stage_and_publish(&todo, store_dir, store_fd.as_fd(), &mut report, sync)?
        };
        if !sync {
            let names: Vec<&str> = published.iter().map(|p| p.base_name()).collect();
            self.write_behind().note_trees(store_dir, &names);
        }

        let mut published = published;
        let mut mark = published.clone();
        mark.extend(adopt.iter().cloned());
        // A path whose reference (in this call) did not become valid stays
        // invalid too, its tree present but unregistered as valid.
        let in_call: HashSet<&StorePath> = paths.iter().collect();
        let mut valid: HashSet<StorePath> = mark.iter().cloned().collect();
        valid.extend(report.already.iter().cloned());
        loop {
            let broken: Vec<(StorePath, StorePath)> = mark
                .iter()
                .filter_map(|p| {
                    refs.get(p)?
                        .iter()
                        .find(|r| in_call.contains(r) && !valid.contains(*r))
                        .map(|r| (p.clone(), r.clone()))
                })
                .collect();
            if broken.is_empty() {
                break;
            }
            for (p, r) in broken {
                valid.remove(&p);
                mark.retain(|m| *m != p);
                published.retain(|m| *m != p);
                adopt.retain(|m| *m != p);
                report.failed.push(MaterialiseFailure {
                    path: p,
                    reason: format!("its reference '{r}' did not become valid"),
                });
            }
        }
        if !mark.is_empty() {
            let m = mark.clone();
            let durability = if sync {
                Durability::Durable
            } else {
                Durability::Relaxed
            };
            self.db().write(durability, move |t| {
                for p in &m {
                    t.set_state(p, PathState::Materialised)?;
                }
                Ok(())
            })?;
        }
        report.materialised = published;
        report.adopted = adopt;
        Ok(report)
    }

    pub(crate) fn stage_and_publish(
        &self,
        todo: &[(StorePath, Node)],
        store_dir: &Path,
        store_fd: BorrowedFd<'_>,
        report: &mut MaterialiseReport,
        sync: bool,
    ) -> Result<Vec<StorePath>, StoreError> {
        self.stage_and_publish_checked(
            todo,
            store_dir,
            store_fd,
            report,
            None,
            sync,
            &mut |_, _| HashMap::new(),
        )
    }

    /// [`stage_and_publish`](Self::stage_and_publish) with a last check
    /// once everything is staged and synced, before anything is published:
    /// `before_publish` gets the indexes (into `todo`) that failed staging
    /// (and, with `render`, each path's NAR as staged) and returns more
    /// failures by index (e.g. a narHash mismatch); those paths are not
    /// published, and their staged trees are removed.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_and_publish_checked(
        &self,
        todo: &[(StorePath, Node)],
        store_dir: &Path,
        store_fd: BorrowedFd<'_>,
        report: &mut MaterialiseReport,
        render: Option<&[u64]>,
        sync: bool,
        before_publish: BeforePublish<'_>,
    ) -> Result<Vec<StorePath>, StoreError> {
        let batch = StoreTmpDir::new(store_dir)
            .map_err(StoreError::io("create a staging directory in", store_dir))?;
        let batch_path = batch.path();
        let result = self.stage_and_publish_in(
            todo,
            batch.fd(),
            store_fd,
            report,
            render,
            sync,
            before_publish,
        );
        // Whatever was not published (failed paths) goes, still locked.
        let cleanup = batch
            .remove()
            .map_err(StoreError::io("remove", &batch_path));
        let published = result?;
        cleanup?;
        Ok(published)
    }

    /// Before the first materialisation into `store_dir`: remove staging
    /// directories left there by a crash (unlocked `tmp-ekabuild-*`).
    pub(crate) fn sweep_staging_once(&self, store_dir: &Path) {
        if self.mark_store_dir_swept(store_dir) {
            // Best effort: a GC removes them too.
            let _ = crate::tmpdir::sweep_stale(store_dir);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_and_publish_in(
        &self,
        todo: &[(StorePath, Node)],
        batch_fd: BorrowedFd<'_>,
        store_fd: BorrowedFd<'_>,
        report: &mut MaterialiseReport,
        render: Option<&[u64]>,
        sync: bool,
        before_publish: BeforePublish<'_>,
    ) -> Result<Vec<StorePath>, StoreError> {
        let staged = self.stage_in(todo, batch_fd, report, render, sync)?;
        let mut failures = staged.failures;
        let failed: HashSet<usize> = failures.keys().copied().collect();
        for (i, reason) in before_publish(&failed, &staged.rendered) {
            failures.entry(i).or_insert(reason);
        }
        self.publish_from(
            todo,
            &staged.root_is_dir,
            &failures,
            batch_fd,
            store_fd,
            report,
            sync,
        )
    }

    /// Phases 1–4 (see the [module docs](self)): stage every path of
    /// `todo` under `batch_fd`, then `syncfs`. Per-path failures are in the
    /// result.
    ///
    /// With `render` (one size hint per path, e.g. its narSize), each path
    /// is instead staged **while its NAR is rendered** into SHA-256, from
    /// the same verified reads (`docs/m4-design.md` §2.7 step 4; concern
    /// 106: the narHash check used to read and decompress every object a
    /// second time). A path is staged by one thread, in NAR order; paths
    /// run in parallel, largest first, so the largest is not the tail.
    pub(crate) fn stage_in(
        &self,
        todo: &[(StorePath, Node)],
        batch_fd: BorrowedFd<'_>,
        report: &mut MaterialiseReport,
        render: Option<&[u64]>,
        sync: bool,
    ) -> Result<Staged, StoreError> {
        if let Some(sizes) = render {
            return self.stage_rendering(todo, batch_fd, report, sizes, sync);
        }
        let failures: Mutex<HashMap<usize, String>> = Mutex::new(HashMap::new());
        let fail = |i: usize, reason: String| {
            failures.lock().entry(i).or_insert(reason);
        };

        // Phase 1: directories, per path in parallel.
        let plan = |(i, (p, root)): (usize, &(StorePath, Node))| match self
            .plan_path(i, p, root, batch_fd)
        {
            Ok(plan) => plan,
            Err(e) => {
                fail(i, format!("staging directories: {e}"));
                Plan::default()
            }
        };
        // A single small path (a serial client's add) is staged on the
        // calling thread: handing it to the pool costs more than the work.
        let small = todo.len() == 1;
        let plans: Vec<Plan> = if small {
            todo.iter().enumerate().map(plan).collect()
        } else {
            todo.par_iter().enumerate().map(plan).collect()
        };

        // Phase 2: files and symlinks of the whole batch in parallel.
        let leaves: Vec<&Leaf> = plans.iter().flat_map(|p| p.leaves.iter()).collect();
        let small = small && leaves.len() <= SMALL_LEAVES;
        let counts = Mutex::new((0u64, 0u64, 0u64));
        let write = |leaf: &&Leaf| {
            if failures.lock().contains_key(&leaf.path_idx) {
                return;
            }
            match self.write_leaf(batch_fd, leaf) {
                Ok(bytes) => {
                    let mut c = counts.lock();
                    match leaf.kind {
                        LeafKind::File { .. } => {
                            c.0 += 1;
                            c.1 += bytes;
                        }
                        LeafKind::Symlink(_) => c.2 += 1,
                    }
                }
                Err(e) => fail(
                    leaf.path_idx,
                    format!(
                        "writing {}: {e}",
                        String::from_utf8_lossy(&join_rel(&leaf.parent, &leaf.name))
                    ),
                ),
            }
        };
        if small {
            leaves.iter().for_each(write);
        } else {
            leaves.par_iter().with_max_len(16).for_each(write);
        }
        let (files, bytes, symlinks) = *counts.lock();
        report.files += files;
        report.bytes += bytes;
        report.symlinks += symlinks;

        // Phase 3: directory metadata, children before parents.
        let dir_meta = |(i, plan): (usize, &Plan)| {
            if failures.lock().contains_key(&i) {
                return;
            }
            for rel in &plan.dirs {
                let r = fsutil::open_dir_beneath(batch_fd, rel).and_then(|fd| {
                    fchmod(&fd, Mode::from_raw_mode(0o555))?;
                    futimens(&fd, &canonical_times())?;
                    Ok(())
                });
                if let Err(e) = r {
                    fail(i, format!("directory metadata: {e}"));
                    return;
                }
            }
        };
        if small {
            plans.iter().enumerate().for_each(dir_meta);
        } else {
            plans.par_iter().enumerate().for_each(dir_meta);
        }
        report.dirs += plans
            .iter()
            .map(|p| p.dirs.len() as u64 + u64::from(p.root_is_dir))
            .sum::<u64>();

        // Phase 4: one syncfs for all staged data (a deferred add leaves it
        // to the write-behind flusher).
        if sync {
            self.syncfs(batch_fd)
                .map_err(StoreError::io("syncfs", "staging directory"))?;
        }

        Ok(Staged {
            failures: failures.into_inner(),
            root_is_dir: plans.iter().map(|p| p.root_is_dir).collect(),
            rendered: Vec::new(),
        })
    }

    /// [`stage_in`](Self::stage_in) with `render`.
    fn stage_rendering(
        &self,
        todo: &[(StorePath, Node)],
        batch_fd: BorrowedFd<'_>,
        report: &mut MaterialiseReport,
        sizes: &[u64],
        sync: bool,
    ) -> Result<Staged, StoreError> {
        let mut order: Vec<usize> = (0..todo.len()).collect();
        order.sort_by_key(|&i| std::cmp::Reverse(sizes.get(i).copied().unwrap_or(0)));
        type Out = Result<(RenderCounts, NarDigest), StoreError>;
        let results: Vec<Mutex<Option<Out>>> = todo.iter().map(|_| Mutex::new(None)).collect();
        // Started strictly in `order` (rayon's splitting would leave the
        // second largest path behind the largest on one thread).
        let next = std::sync::atomic::AtomicUsize::new(0);
        let workers = rayon::current_num_threads().min(todo.len()).max(1);
        (0..workers).into_par_iter().for_each(|_| {
            loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(&i) = order.get(k) else { break };
                let (p, root) = &todo[i];
                let r = self.stage_render_path(p.base_name().as_bytes(), root, batch_fd);
                *results[i].lock() = Some(r);
            }
        });
        let mut staged = Staged::default();
        for (i, ((_, root), r)) in todo.iter().zip(results).enumerate() {
            staged
                .root_is_dir
                .push(matches!(root, Node::Directory { .. }));
            match r.into_inner() {
                Some(Ok((c, digest))) => {
                    report.files += c.files;
                    report.bytes += c.bytes;
                    report.symlinks += c.symlinks;
                    report.dirs += c.dirs;
                    staged.rendered.push(Some(digest));
                }
                Some(Err(e)) => {
                    staged.failures.insert(i, format!("staging: {e}"));
                    staged.rendered.push(None);
                }
                None => {
                    staged.failures.insert(i, "not staged".to_owned());
                    staged.rendered.push(None);
                }
            }
        }
        if sync {
            self.syncfs(batch_fd)
                .map_err(StoreError::io("syncfs", "staging directory"))?;
        }
        Ok(staged)
    }

    /// Stages one path as `name` under `batch_fd` while rendering its NAR.
    pub(crate) fn stage_render_path(
        &self,
        name: &[u8],
        root: &Node,
        batch_fd: BorrowedFd<'_>,
    ) -> Result<(RenderCounts, NarDigest), StoreError> {
        let sink = BufWriter::with_capacity(256 * 1024, NarHasher::new(io::sink()));
        let mut w = NarWriter::new(sink)?;
        let mut counts = RenderCounts::default();
        let mut buf = vec![0u8; 256 * 1024];
        self.stage_render_node(
            &mut w,
            root,
            batch_fd,
            name,
            name,
            true,
            &mut counts,
            &mut buf,
        )?;
        let sink = w.finish()?;
        let hasher = sink
            .into_inner()
            .map_err(|e| StoreError::io("hash", "rendered NAR")(e.into_error()))?;
        let (_, hash, size) = hasher.finish();
        Ok((counts, NarDigest { hash, size }))
    }

    /// One node of [`stage_render_path`](Self::stage_render_path): `name`
    /// in `parent_fd` (`rel` relative to the batch dir, for messages).
    #[allow(clippy::too_many_arguments)]
    fn stage_render_node(
        &self,
        w: &mut HashSink,
        node: &Node,
        parent_fd: BorrowedFd<'_>,
        name: &[u8],
        rel: &[u8],
        is_root: bool,
        counts: &mut RenderCounts,
        buf: &mut [u8],
    ) -> Result<(), StoreError> {
        let lossy = || String::from_utf8_lossy(rel).into_owned();
        match node {
            Node::Symlink { target } => {
                symlinkat(target.as_bytes(), parent_fd, name)
                    .map_err(|e| StoreError::io("symlink", lossy())(e.into()))?;
                utimensat(
                    parent_fd,
                    name,
                    &canonical_times(),
                    AtFlags::SYMLINK_NOFOLLOW,
                )
                .map_err(|e| StoreError::io("utimensat", lossy())(e.into()))?;
                w.symlink(target.as_bytes())?;
                counts.symlinks += 1;
            }
            Node::File {
                digest,
                size,
                executable,
            } => {
                let fd = openat(
                    parent_fd,
                    name,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )
                .map_err(|e| StoreError::io("create", lossy())(e.into()))?;
                let mut file = File::from(fd);
                let mut reader = self.objects().read_file(*digest)?;
                if reader.size() != *size {
                    return Err(StoreError::Other(format!(
                        "blob {digest} has {} bytes, node says {size}",
                        reader.size()
                    )));
                }
                w.file(*executable, *size)?;
                let mut n = 0u64;
                loop {
                    let k = match reader.read(buf) {
                        Ok(0) => break,
                        Ok(k) => k,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(StoreError::io("read", digest.to_string())(e)),
                    };
                    file.write_all(&buf[..k])
                        .map_err(StoreError::io("write", lossy()))?;
                    w.write_all(&buf[..k])
                        .map_err(StoreError::io("render", digest.to_string()))?;
                    n += k as u64;
                }
                if n != *size {
                    return Err(StoreError::Other(format!(
                        "blob {digest} yielded {n} bytes, expected {size}"
                    )));
                }
                let mode = if *executable { 0o555 } else { 0o444 };
                fchmod(&file, Mode::from_raw_mode(mode))
                    .map_err(|e| StoreError::io("chmod", lossy())(e.into()))?;
                futimens(&file, &canonical_times())
                    .map_err(|e| StoreError::io("futimens", lossy())(e.into()))?;
                counts.files += 1;
                counts.bytes += n;
            }
            Node::Directory { digest, size } => {
                let dir = self.objects().get_directory(*digest)?;
                if dir.size() != *size {
                    return Err(StoreError::Other(format!(
                        "directory {digest}: node says size {size}, object has {}",
                        dir.size()
                    )));
                }
                mkdirat(parent_fd, name, Mode::from_raw_mode(0o700))
                    .map_err(|e| StoreError::io("mkdir", lossy())(errno_io(e)))?;
                let fd = open_subdir(parent_fd, name).map_err(StoreError::io("open", lossy()))?;
                counts.dirs += 1;
                w.directory()?;
                for (child_name, child) in dir.iter() {
                    let child_name = child_name.as_bytes();
                    w.entry(child_name)?;
                    let child_rel = join_rel(rel, child_name);
                    self.stage_render_node(
                        w,
                        child,
                        fd.as_fd(),
                        child_name,
                        &child_rel,
                        false,
                        counts,
                        buf,
                    )?;
                }
                w.end_directory()?;
                // Children first; the root keeps 0700 until it is
                // published (`publish_from`).
                if !is_root {
                    fchmod(&fd, Mode::from_raw_mode(0o555))
                        .map_err(|e| StoreError::io("chmod", lossy())(e.into()))?;
                    futimens(&fd, &canonical_times())
                        .map_err(|e| StoreError::io("futimens", lossy())(e.into()))?;
                }
            }
        }
        Ok(())
    }

    /// Phase 5: publish every staged path of `todo` (under `batch_fd`)
    /// except `failures` (reported), then `syncfs` the store dir.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn publish_from(
        &self,
        todo: &[(StorePath, Node)],
        root_is_dir: &[bool],
        failures: &HashMap<usize, String>,
        batch_fd: BorrowedFd<'_>,
        store_fd: BorrowedFd<'_>,
        report: &mut MaterialiseReport,
        sync: bool,
    ) -> Result<Vec<StorePath>, StoreError> {
        let mut published = Vec::new();
        for (i, ((p, _), &root_is_dir)) in todo.iter().zip(root_is_dir).enumerate() {
            if let Some(reason) = failures.get(&i) {
                report.failed.push(MaterialiseFailure {
                    path: p.clone(),
                    reason: reason.clone(),
                });
                continue;
            }
            let name = p.base_name();
            match renameat_with(batch_fd, name, store_fd, name, RenameFlags::NOREPLACE) {
                Ok(()) => {}
                Err(e) => {
                    let reason = if e == rustix::io::Errno::EXIST {
                        "appeared in the store dir during materialisation; not replaced".to_owned()
                    } else {
                        format!("rename: {e}")
                    };
                    report.failed.push(MaterialiseFailure {
                        path: p.clone(),
                        reason,
                    });
                    continue;
                }
            }
            if root_is_dir && let Err(e) = canonicalise_root(store_fd, name) {
                report.failed.push(MaterialiseFailure {
                    path: p.clone(),
                    reason: format!("published, but fixing root metadata failed: {e}"),
                });
                continue;
            }
            published.push(p.clone());
        }
        // The renames and root metadata changes, before the DB says so.
        if sync {
            self.syncfs(store_fd)
                .map_err(StoreError::io("syncfs", "store dir"))?;
        }
        Ok(published)
    }

    /// Creates the path's directories under `batch_fd` and lists its leaves.
    fn plan_path(
        &self,
        idx: usize,
        path: &StorePath,
        root: &Node,
        batch_fd: BorrowedFd<'_>,
    ) -> Result<Plan, StoreError> {
        let mut plan = Plan::default();
        let name = path.base_name().as_bytes();
        match root {
            Node::Directory { .. } => {
                plan.root_is_dir = true;
                self.plan_dir(idx, root, batch_fd, b"", name, &mut plan, true)?;
            }
            other => plan
                .leaves
                .extend(leaf(idx, Vec::new(), name.to_vec(), other)),
        }
        Ok(plan)
    }

    /// Creates directory `name` in `parent_fd` (at `parent_rel`) and
    /// recurses into it.
    #[allow(clippy::too_many_arguments)]
    fn plan_dir(
        &self,
        idx: usize,
        node: &Node,
        parent_fd: BorrowedFd<'_>,
        parent_rel: &[u8],
        name: &[u8],
        plan: &mut Plan,
        is_root: bool,
    ) -> Result<(), StoreError> {
        let Node::Directory { digest, size } = node else {
            return Err(StoreError::Other("not a directory".into()));
        };
        let rel = join_rel(parent_rel, name);
        let dir = self.objects().get_directory(*digest)?;
        if dir.size() != *size {
            return Err(StoreError::Other(format!(
                "directory {digest}: node says size {size}, object has {}",
                dir.size()
            )));
        }
        let lossy = || String::from_utf8_lossy(&rel).into_owned();
        mkdirat(parent_fd, name, Mode::from_raw_mode(0o700))
            .map_err(|e| StoreError::io("mkdir", lossy())(errno_io(e)))?;
        let fd = open_subdir(parent_fd, name).map_err(StoreError::io("open", lossy()))?;
        for (child_name, child) in dir.iter() {
            match child {
                Node::Directory { .. } => self.plan_dir(
                    idx,
                    child,
                    fd.as_fd(),
                    &rel,
                    child_name.as_bytes(),
                    plan,
                    false,
                )?,
                other => plan.leaves.extend(leaf(
                    idx,
                    rel.clone(),
                    child_name.as_bytes().to_vec(),
                    other,
                )),
            }
        }
        if !is_root {
            plan.dirs.push(rel);
        }
        Ok(())
    }

    /// Writes one file or symlink; returns the bytes written.
    fn write_leaf(&self, batch_fd: BorrowedFd<'_>, leaf: &Leaf) -> Result<u64, StoreError> {
        let parent_rel = String::from_utf8_lossy(&leaf.parent).into_owned();
        let parent = fsutil::open_dir_beneath(batch_fd, &leaf.parent)
            .map_err(StoreError::io("open", parent_rel.clone()))?;
        let rel = || String::from_utf8_lossy(&join_rel(&leaf.parent, &leaf.name)).into_owned();
        match &leaf.kind {
            LeafKind::Symlink(target) => {
                symlinkat(&target[..], &parent, &leaf.name[..])
                    .map_err(|e| StoreError::io("symlink", rel())(e.into()))?;
                utimensat(
                    &parent,
                    &leaf.name[..],
                    &canonical_times(),
                    AtFlags::SYMLINK_NOFOLLOW,
                )
                .map_err(|e| StoreError::io("utimensat", rel())(e.into()))?;
                Ok(0)
            }
            LeafKind::File {
                digest,
                size,
                executable,
            } => {
                let fd = openat(
                    &parent,
                    &leaf.name[..],
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )
                .map_err(|e| StoreError::io("create", rel())(e.into()))?;
                let mut file = File::from(fd);
                let mut reader = self.objects().read_file(*digest)?;
                if reader.size() != *size {
                    return Err(StoreError::Other(format!(
                        "blob {digest} has {} bytes, node says {size}",
                        reader.size()
                    )));
                }
                let n = io::copy(&mut reader, &mut file).map_err(StoreError::io("write", rel()))?;
                if n != *size {
                    return Err(StoreError::Other(format!(
                        "blob {digest} yielded {n} bytes, expected {size}"
                    )));
                }
                file.flush().map_err(StoreError::io("write", rel()))?;
                let mode = if *executable { 0o555 } else { 0o444 };
                fchmod(&file, Mode::from_raw_mode(mode))
                    .map_err(|e| StoreError::io("chmod", rel())(e.into()))?;
                futimens(&file, &canonical_times())
                    .map_err(|e| StoreError::io("futimens", rel())(e.into()))?;
                Ok(n)
            }
        }
    }
}

/// The leaf for a file or symlink node; `None` for a directory.
fn leaf(idx: usize, parent: Vec<u8>, name: Vec<u8>, node: &Node) -> Option<Leaf> {
    let kind = match node {
        Node::File {
            digest,
            size,
            executable,
        } => LeafKind::File {
            digest: *digest,
            size: *size,
            executable: *executable,
        },
        Node::Symlink { target } => LeafKind::Symlink(target.as_bytes().to_vec()),
        Node::Directory { .. } => return None,
    };
    Some(Leaf {
        path_idx: idx,
        parent,
        name,
        kind,
    })
}

/// Gives a published top-level directory its canonical mode and mtime
/// (no-op for files and symlinks, which are staged with them).
pub(crate) fn canonicalise_root(store_fd: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    let st = statat(store_fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::Directory {
        return Ok(());
    }
    let fd = open_subdir(store_fd, name.as_bytes())?;
    fchmod(&fd, Mode::from_raw_mode(0o555))?;
    futimens(&fd, &canonical_times())?;
    Ok(())
}
