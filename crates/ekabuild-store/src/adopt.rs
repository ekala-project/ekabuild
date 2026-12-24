//! Committing a path whose tree is already in the CAS:
//! [`Store::adopt_trees`] and [`Store::adopt_tree`] (`docs/m4-design.md`
//! §2.7 step 4, §5.3). This is how a CAS substitution (objects fetched with
//! [`ObjectStore::ingest_records`](crate::objects::ObjectStore::ingest_records))
//! and a re-materialisation from the cold tier ([`crate::cold`]) make a
//! path valid.
//!
//! For a batch of paths:
//!
//! 1. under an [`IngestLease`](crate::objects::IngestLease), every object
//!    of every tree is looked up (directories and blob indexes are read,
//!    verified); pending ones join the batch's commit set. A path with a
//!    missing object fails ([`AdoptFailure::MissingObjects`]); so does one
//!    with a reference that is neither valid nor in the batch;
//! 2. the trees are staged ([`crate::materialise`]) while, in parallel,
//!    the NAR of each is rendered from the CAS into SHA-256;
//! 3. **before anything is published**, each NAR's hash and size are
//!    compared with `info.nar_hash`/`nar_size`: a mismatch fails the path
//!    (and every path of the batch that refers to it), its staging is
//!    removed and nothing is registered ([`AdoptFailure::NarMismatch`]);
//! 4. the others are published by `rename`, and `syncfs`ed;
//! 5. the packs are synced, then **one durable DB write** inserts the
//!    object rows and registers every published path as valid, with its
//!    root node, references, derivation outputs and `CASSig`s.
//!
//! Valid ⇒ materialised holds: a path is only ever registered valid after
//! its tree is published and synced. A crash before step 5 leaves at most
//! present-but-invalid trees (no row), which the garbage collector removes
//! and the next adoption replaces, plus unreferenced pack bytes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{self, BufWriter};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use ekabuild_core::{HashAlgo, StorePath, ValidPathInfo};
use ekabuild_db::{Durability, NewPath, PathState};
use ekabuild_nar::NarHasher;
use ekacas::chunking::is_chunked;
use ekacas::{DirectoryDigest, Node};
use rayon::prelude::*;
use rustix::fs::{AtFlags, RenameFlags, renameat_with, statat};

use crate::error::{NarDigest, StoreError};
use crate::fsutil;
use crate::index_db::insert_object_rows;
use crate::manifest::insert_cas_sigs;
use crate::materialise::{MaterialiseReport, canonicalise_root};
use crate::objects::{CommitSet, IngestLease, ObjectKey, ObjectKind, Precheck};
use crate::store::{Store, root_from_node};
use crate::tmpdir::StoreTmpDir;

/// One path for [`Store::adopt_trees`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptPath {
    /// Its metadata. `nar_hash` (SHA-256) and `nar_size` are what the tree
    /// must render to; the caller has established that they are trusted
    /// (a `Sig`, a verified CA, a trusted client, or the cold tier).
    pub info: ValidPathInfo,
    /// The root node of its tree in the CAS.
    pub root: Node,
    /// `CASSig`s to record with it ([`Store::path_cas_sigs`]).
    pub cas_sigs: BTreeSet<ekacas::Signature>,
    /// For a `.drv`: its statically known outputs.
    pub drv_outputs: BTreeMap<String, StorePath>,
}

impl AdoptPath {
    /// A path with no `CASSig`s and no derivation outputs.
    pub fn new(info: ValidPathInfo, root: Node) -> Self {
        Self {
            info,
            root,
            cas_sigs: BTreeSet::new(),
            drv_outputs: BTreeMap::new(),
        }
    }
}

/// Why a path of [`Store::adopt_trees`] was not adopted. Nothing of it was
/// registered.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdoptFailure {
    /// These objects of its tree are not in the CAS (fetch them, or fall
    /// back to a NAR).
    MissingObjects(Vec<ObjectKey>),
    /// The tree renders to a different NAR than the statement says.
    NarMismatch {
        /// What `info` says.
        expected: NarDigest,
        /// What the tree renders to.
        actual: NarDigest,
    },
    /// A reference is neither valid nor adopted in the same batch.
    Reference(StorePath),
    /// Anything else (an unreadable object, staging, publishing).
    Other(String),
}

impl std::fmt::Display for AdoptFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingObjects(keys) => {
                write!(f, "{} objects are missing from the CAS", keys.len())?;
                if let Some(k) = keys.first() {
                    write!(f, " (first: {} {})", k.kind, k.digest)?;
                }
                Ok(())
            }
            Self::NarMismatch { expected, actual } => {
                write!(f, "the tree renders to {actual}, expected {expected}")
            }
            Self::Reference(r) => write!(f, "its reference '{r}' is not valid"),
            Self::Other(s) => f.write_str(s),
        }
    }
}

/// A tree staged by [`Store::stage_tree`], not yet visible; dropping it
/// removes the staging and releases its lease.
#[derive(Debug)]
pub struct StagedTree {
    item: AdoptPath,
    store_dir: PathBuf,
    tmp: StoreTmpDir,
    root_is_dir: bool,
    rendered: NarDigest,
    set: CommitSet,
    _lease: IngestLease,
}

impl StagedTree {
    /// The path.
    pub fn path(&self) -> &StorePath {
        &self.item.info.path
    }

    /// What it was staged with.
    pub fn item(&self) -> &AdoptPath {
        &self.item
    }

    /// The narHash and narSize of its tree, rendered from the CAS.
    pub fn rendered(&self) -> &NarDigest {
        &self.rendered
    }

    /// Whether the rendered NAR is the one its info says.
    pub fn matches(&self) -> bool {
        self.rendered.hash == self.item.info.info.nar_hash
            && self.rendered.size == self.item.info.info.nar_size
    }
}

/// The result of [`Store::adopt_trees`].
#[derive(Debug, Clone, Default)]
pub struct AdoptReport {
    /// Paths newly registered valid.
    pub adopted: Vec<StorePath>,
    /// Paths that were already valid (left untouched).
    pub already: Vec<StorePath>,
    /// Paths that failed, with why.
    pub failed: Vec<(StorePath, AdoptFailure)>,
    /// Regular files written.
    pub files: u64,
    /// Bytes of file content written.
    pub bytes: u64,
}

impl Store {
    /// Adopts one path: [`adopt_trees`](Self::adopt_trees) for a batch of
    /// one, its failure as an error ([`StoreError::NarMismatch`] for a
    /// narHash mismatch, [`StoreError::Object`] for a missing object).
    /// Already valid is success.
    pub fn adopt_tree(
        &self,
        store_dir: &Path,
        info: &ValidPathInfo,
        root: &Node,
    ) -> Result<(), StoreError> {
        let r = self.adopt_trees(store_dir, vec![AdoptPath::new(info.clone(), root.clone())])?;
        match r.failed.into_iter().next() {
            None => Ok(()),
            Some((p, AdoptFailure::NarMismatch { expected, actual })) => {
                Err(StoreError::NarMismatch {
                    path: p.base_name().to_owned(),
                    expected,
                    actual,
                })
            }
            Some((_, AdoptFailure::MissingObjects(keys))) if !keys.is_empty() => {
                Err(StoreError::Object(crate::objects::ObjectError::NotFound {
                    kind: keys[0].kind,
                    digest: keys[0].digest,
                }))
            }
            Some((p, f)) => Err(StoreError::Other(format!("adopting '{p}': {f}"))),
        }
    }

    /// Makes `items` valid under `store_dir` from trees already in the CAS
    /// (see the [module docs](self)): objects checked, trees staged while
    /// their NARs are hashed, the hashes compared before anything is
    /// published, then one durable registration. A path may refer to an
    /// earlier or later one of the batch. Paths already valid are left
    /// alone. Whatever is at `<store_dir>/<path>` for a path that is not
    /// valid is deleted first, as upstream does before substituting.
    ///
    /// Per-path problems are in the report; only problems with the batch
    /// as a whole (store dir unusable, DB failure) are errors.
    pub fn adopt_trees(
        &self,
        store_dir: &Path,
        items: Vec<AdoptPath>,
    ) -> Result<AdoptReport, StoreError> {
        self.check_writable_store_dir(store_dir)?;
        let store_fd = fsutil::open_dir(store_dir).map_err(StoreError::io("open", store_dir))?;
        self.sweep_staging_once(store_dir);
        let _lease = self.objects().ingest_lease();
        let mut report = AdoptReport::default();
        let mut set = CommitSet::new();

        // 1. Classify, and check every object and reference.
        let in_batch: HashSet<StorePath> = items.iter().map(|i| i.info.path.clone()).collect();
        let mut todo: Vec<AdoptPath> = Vec::new();
        for it in items {
            let p = it.info.path.clone();
            let mut fail = |f: AdoptFailure| report.failed.push((p.clone(), f));
            if it.info.info.nar_hash.algo() != HashAlgo::Sha256 {
                fail(AdoptFailure::Other(format!(
                    "narHash is {}, not SHA-256",
                    it.info.info.nar_hash.algo()
                )));
                continue;
            }
            if matches!(self.path_record(&p)?, Some(r) if r.state == PathState::Materialised) {
                report.already.push(p);
                continue;
            }
            match self.check_objects(&it.root, &mut set) {
                Ok(missing) if !missing.is_empty() => {
                    fail(AdoptFailure::MissingObjects(missing));
                    continue;
                }
                Ok(_) => {}
                Err(e) => {
                    fail(AdoptFailure::Other(e.to_string()));
                    continue;
                }
            }
            let outside: Vec<StorePath> = it
                .info
                .info
                .references
                .iter()
                .filter(|r| **r != p && !in_batch.contains(*r))
                .cloned()
                .collect();
            let valid = self.db().query_valid(&outside)?;
            if let Some(r) = outside.iter().find(|r| !valid.contains(*r)) {
                fail(AdoptFailure::Reference(r.clone()));
                continue;
            }
            // Upstream deletes an invalid path before substituting it.
            match statat(&store_fd, p.base_name(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => {
                    if let Err(e) =
                        fsutil::remove_tree_at(store_fd.as_fd(), p.base_name().as_bytes())
                    {
                        fail(AdoptFailure::Other(format!(
                            "removing the invalid {}: {e}",
                            store_dir.join(p.base_name()).display()
                        )));
                        continue;
                    }
                }
                Err(rustix::io::Errno::NOENT) => {}
                Err(e) => {
                    fail(AdoptFailure::Other(format!("stat: {e}")));
                    continue;
                }
            }
            todo.push(it);
        }
        // A path whose in-batch reference failed fails too.
        let valid_now: HashSet<StorePath> = report.already.iter().cloned().collect();
        loop {
            let failed: HashSet<&StorePath> = report.failed.iter().map(|(p, _)| p).collect();
            let broken: Vec<(usize, StorePath)> = todo
                .iter()
                .enumerate()
                .filter_map(|(i, it)| {
                    it.info
                        .info
                        .references
                        .iter()
                        .find(|r| failed.contains(r) && !valid_now.contains(*r))
                        .map(|r| (i, r.clone()))
                })
                .collect();
            if broken.is_empty() {
                break;
            }
            for (i, r) in broken.into_iter().rev() {
                let it = todo.remove(i);
                report
                    .failed
                    .push((it.info.path, AdoptFailure::Reference(r)));
            }
        }
        if todo.is_empty() {
            return Ok(report);
        }

        // 2-4. Stage while hashing; compare before publishing.
        let staged: Vec<(StorePath, Node)> = todo
            .iter()
            .map(|it| (it.info.path.clone(), it.root.clone()))
            .collect();
        let mut mreport = MaterialiseReport::default();
        let mut mismatches: HashMap<usize, AdoptFailure> = HashMap::new();
        let published = std::thread::scope(|s| {
            let hashing = s.spawn(|| {
                staged
                    .par_iter()
                    .map(|(_, root)| self.render_digest(root))
                    .collect::<Vec<_>>()
            });
            let mut hashing = Some(hashing);
            let mut check = |staging_failed: &HashSet<usize>| -> HashMap<usize, String> {
                let mut out: HashMap<usize, String> = HashMap::new();
                let results = match hashing.take().map(|h| h.join()) {
                    Some(Ok(r)) => r,
                    _ => {
                        return (0..staged.len())
                            .map(|i| (i, "hashing the rendered NAR failed".to_owned()))
                            .collect();
                    }
                };
                for (i, r) in results.into_iter().enumerate() {
                    let want = NarDigest {
                        hash: todo[i].info.info.nar_hash.clone(),
                        size: todo[i].info.info.nar_size,
                    };
                    match r {
                        Ok(got) if got == want => {}
                        Ok(got) => {
                            let f = AdoptFailure::NarMismatch {
                                expected: want,
                                actual: got,
                            };
                            out.insert(i, f.to_string());
                            mismatches.insert(i, f);
                        }
                        Err(e) => {
                            out.insert(i, format!("rendering from the CAS: {e}"));
                        }
                    }
                }
                // Referrers (in the batch) of failed paths are not published.
                let index: HashMap<&StorePath, usize> = staged
                    .iter()
                    .enumerate()
                    .map(|(i, (p, _))| (p, i))
                    .collect();
                loop {
                    let mut more = Vec::new();
                    for (i, it) in todo.iter().enumerate() {
                        if out.contains_key(&i) || staging_failed.contains(&i) {
                            continue;
                        }
                        let bad = it.info.info.references.iter().find(|r| {
                            index.get(r).is_some_and(|&j| {
                                j != i && (out.contains_key(&j) || staging_failed.contains(&j))
                            })
                        });
                        if let Some(r) = bad {
                            more.push((i, r.clone()));
                        }
                    }
                    if more.is_empty() {
                        break;
                    }
                    for (i, r) in more {
                        out.insert(i, format!("its reference '{r}' did not become valid"));
                        mismatches.insert(i, AdoptFailure::Reference(r));
                    }
                }
                out
            };
            self.stage_and_publish_checked(
                &staged,
                store_dir,
                store_fd.as_fd(),
                &mut mreport,
                &mut check,
            )
        })?;
        report.files = mreport.files;
        report.bytes = mreport.bytes;
        let index: HashMap<StorePath, usize> = staged
            .iter()
            .enumerate()
            .map(|(i, (p, _))| (p.clone(), i))
            .collect();
        for f in mreport.failed {
            let why = index
                .get(&f.path)
                .and_then(|i| mismatches.remove(i))
                .unwrap_or(AdoptFailure::Other(f.reason));
            report.failed.push((f.path, why));
        }
        // A rename can still fail (something appeared): its referrers in
        // the batch stay unregistered, their trees present but invalid.
        let mut published: Vec<StorePath> = published;
        loop {
            let ok: HashSet<&StorePath> = published.iter().chain(&report.already).collect();
            let broken: Vec<(StorePath, StorePath)> = published
                .iter()
                .filter_map(|p| {
                    let it = &todo[index[p]];
                    it.info
                        .info
                        .references
                        .iter()
                        .find(|r| *r != p && in_batch.contains(*r) && !ok.contains(r))
                        .map(|r| (p.clone(), r.clone()))
                })
                .collect();
            if broken.is_empty() {
                break;
            }
            for (p, r) in broken {
                published.retain(|q| *q != p);
                report.failed.push((p, AdoptFailure::Reference(r)));
            }
        }
        if published.is_empty() {
            return Ok(report);
        }

        // 5. Packs, then one durable registration.
        let rows: Vec<&AdoptPath> = published.iter().map(|p| &todo[index[p]]).collect();
        self.register_adopted(&rows, &set)?;
        report.adopted = published;
        Ok(report)
    }

    /// Step 5 of the [module docs](self): syncs the packs holding the
    /// objects of `set` still pending, then registers `items` (published
    /// and synced) as valid in one durable write with those object rows.
    fn register_adopted(&self, items: &[&AdoptPath], set: &CommitSet) -> Result<(), StoreError> {
        let entries = self.objects().prepare_commit_set(set)?;
        let rows: Vec<(NewPath, Vec<String>)> = items
            .iter()
            .map(|it| {
                let mut np = NewPath::new(it.info.clone(), PathState::Materialised);
                np.root = Some(root_from_node(&it.root));
                np.drv_outputs = it.drv_outputs.clone();
                (np, it.cas_sigs.iter().map(|s| s.to_string()).collect())
            })
            .collect();
        let entries = self.db().write(Durability::Durable, move |t| {
            insert_object_rows(t.conn(), &entries)?;
            let mut replace = Vec::new();
            for (np, _) in &rows {
                if let Some(rec) = t.path_info(&np.info.path)?
                    && rec.state != PathState::Materialised
                {
                    replace.push(np);
                }
            }
            let nps: Vec<NewPath> = rows.iter().map(|(np, _)| np.clone()).collect();
            t.register_valid_paths(&nps)?;
            // Rows that were not valid take this metadata entirely.
            for np in replace {
                t.replace_path(np)?;
            }
            for (np, sigs) in &rows {
                t.set_state(&np.info.path, PathState::Materialised)?;
                if let Some(id) = t.path_id(&np.info.path)? {
                    insert_cas_sigs(t.conn(), id, sigs)?;
                }
                crate::index_db::clear_failure(t.conn(), np.info.path.base_name())?;
            }
            Ok(entries)
        })?;
        self.objects().mark_committed(&entries);
        Ok(())
    }

    /// The first half of a two-phase adoption (the substituter's
    /// `TreeAdopt::prepare`): checks that every object of `item`'s tree is
    /// present (a missing one is [`StoreError::Object`]), then stages the
    /// tree in its own locked directory in `store_dir` while rendering its
    /// NAR, and `syncfs`es. Nothing is visible or registered. The result
    /// holds an ingest lease, so its objects stay; dropping it removes the
    /// staging. Then [`commit_staged`](Self::commit_staged).
    pub fn stage_tree(&self, store_dir: &Path, item: AdoptPath) -> Result<StagedTree, StoreError> {
        self.check_writable_store_dir(store_dir)?;
        self.sweep_staging_once(store_dir);
        let lease = self.objects().ingest_lease();
        let mut set = CommitSet::new();
        let missing = self.check_objects(&item.root, &mut set)?;
        if let Some(k) = missing.first() {
            return Err(StoreError::Object(crate::objects::ObjectError::NotFound {
                kind: k.kind,
                digest: k.digest,
            }));
        }
        let tmp = StoreTmpDir::new(store_dir)
            .map_err(StoreError::io("create a staging directory in", store_dir))?;
        let todo = [(item.info.path.clone(), item.root.clone())];
        let mut mreport = MaterialiseReport::default();
        let (staged, rendered) = std::thread::scope(|s| {
            let hashing = s.spawn(|| self.render_digest(&item.root));
            let staged = self.stage_in(&todo, tmp.fd(), &mut mreport);
            let rendered = hashing
                .join()
                .unwrap_or_else(|_| Err(StoreError::Other("hashing thread panicked".into())));
            (staged, rendered)
        });
        let staged = staged?;
        let rendered = rendered?;
        if let Some(reason) = staged.failures.get(&0) {
            return Err(StoreError::Other(format!(
                "staging '{}': {reason}",
                item.info.path
            )));
        }
        Ok(StagedTree {
            store_dir: store_dir.to_path_buf(),
            root_is_dir: staged.root_is_dir.first().copied().unwrap_or(false),
            item,
            tmp,
            rendered,
            set,
            _lease: lease,
        })
    }

    /// The second half of a two-phase adoption (`TreeAdopt::commit`),
    /// for a batch: each staged path whose rendered NAR equals its
    /// `info.nar_hash`/`nar_size` and whose references are valid (or in the
    /// batch) is published by `rename`; one `syncfs`, then the packs, then
    /// one durable registration of them all. The store itself refuses a
    /// mismatch ([`AdoptFailure::NarMismatch`]): its staging is dropped and
    /// nothing is registered. All items must be staged in one store dir.
    pub fn commit_staged(&self, staged: Vec<StagedTree>) -> Result<AdoptReport, StoreError> {
        let mut report = AdoptReport::default();
        let Some(store_dir) = staged.first().map(|s| s.store_dir.clone()) else {
            return Ok(report);
        };
        if staged.iter().any(|s| s.store_dir != store_dir) {
            return Err(StoreError::Other(
                "commit_staged: paths staged in different store dirs".into(),
            ));
        }
        self.check_writable_store_dir(&store_dir)?;
        let store_fd = fsutil::open_dir(&store_dir).map_err(StoreError::io("open", &store_dir))?;
        let in_batch: HashSet<StorePath> =
            staged.iter().map(|s| s.item.info.path.clone()).collect();
        let mut todo: Vec<StagedTree> = Vec::new();
        for st in staged {
            let p = st.item.info.path.clone();
            let want = NarDigest {
                hash: st.item.info.info.nar_hash.clone(),
                size: st.item.info.info.nar_size,
            };
            if st.rendered != want {
                report.failed.push((
                    p,
                    AdoptFailure::NarMismatch {
                        expected: want,
                        actual: st.rendered.clone(),
                    },
                ));
                continue;
            }
            if matches!(self.path_record(&p)?, Some(r) if r.state == PathState::Materialised) {
                report.already.push(p);
                continue;
            }
            let outside: Vec<StorePath> = st
                .item
                .info
                .info
                .references
                .iter()
                .filter(|r| **r != p && !in_batch.contains(*r))
                .cloned()
                .collect();
            let valid = self.db().query_valid(&outside)?;
            if let Some(r) = outside.iter().find(|r| !valid.contains(*r)) {
                report.failed.push((p, AdoptFailure::Reference(r.clone())));
                continue;
            }
            todo.push(st);
        }
        // Publish, dropping referrers of failed paths first.
        let mut published: Vec<StagedTree> = Vec::new();
        loop {
            let failed: HashSet<StorePath> = report
                .failed
                .iter()
                .map(|(p, _)| p.clone())
                .filter(|p| in_batch.contains(p))
                .collect();
            let (broken, ok): (Vec<StagedTree>, Vec<StagedTree>) =
                std::mem::take(&mut todo).into_iter().partition(|st| {
                    st.item
                        .info
                        .info
                        .references
                        .iter()
                        .any(|r| failed.contains(r))
                });
            todo = ok;
            if broken.is_empty() {
                break;
            }
            for st in broken {
                let r = st
                    .item
                    .info
                    .info
                    .references
                    .iter()
                    .find(|r| failed.contains(*r))
                    .cloned();
                report.failed.push((
                    st.item.info.path.clone(),
                    AdoptFailure::Reference(r.unwrap_or_else(|| st.item.info.path.clone())),
                ));
            }
            if todo.is_empty() {
                break;
            }
        }
        // Topological order is not needed: nothing is valid until the
        // single registration below.
        for st in todo {
            let p = st.item.info.path.clone();
            let name = p.base_name();
            // Upstream deletes an invalid path before substituting it.
            let r = match statat(&store_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => fsutil::remove_tree_at(store_fd.as_fd(), name.as_bytes()),
                Err(rustix::io::Errno::NOENT) => Ok(()),
                Err(e) => Err(e.into()),
            }
            .and_then(|()| {
                renameat_with(st.tmp.fd(), name, &store_fd, name, RenameFlags::NOREPLACE)
                    .map_err(io::Error::from)
            })
            .and_then(|()| {
                if st.root_is_dir {
                    canonicalise_root(store_fd.as_fd(), name)
                } else {
                    Ok(())
                }
            });
            match r {
                Ok(()) => published.push(st),
                Err(e) => report
                    .failed
                    .push((p, AdoptFailure::Other(format!("publishing: {e}")))),
            }
        }
        // A publish failure fails its referrers in the batch (their trees
        // stay, present but invalid).
        loop {
            let ok: HashSet<StorePath> = published
                .iter()
                .map(|s| s.item.info.path.clone())
                .chain(report.already.iter().cloned())
                .collect();
            let pos = published.iter().position(|st| {
                st.item
                    .info
                    .info
                    .references
                    .iter()
                    .any(|r| in_batch.contains(r) && !ok.contains(r))
            });
            let Some(i) = pos else { break };
            let st = published.remove(i);
            let r = st
                .item
                .info
                .info
                .references
                .iter()
                .find(|r| in_batch.contains(*r) && !ok.contains(*r))
                .cloned()
                .unwrap_or_else(|| st.item.info.path.clone());
            report
                .failed
                .push((st.item.info.path.clone(), AdoptFailure::Reference(r)));
        }
        if published.is_empty() {
            return Ok(report);
        }
        self.syncfs(store_fd.as_fd())
            .map_err(StoreError::io("syncfs", &store_dir))?;
        let mut set = CommitSet::new();
        for st in &published {
            set.extend_from(&st.set);
        }
        let items: Vec<&AdoptPath> = published.iter().map(|s| &s.item).collect();
        self.register_adopted(&items, &set)?;
        report.adopted = published.iter().map(|s| s.item.info.path.clone()).collect();
        Ok(report)
    }

    /// The NAR hash and size of the tree under `root`, rendered from the
    /// CAS (every object verified).
    pub(crate) fn render_digest(&self, root: &Node) -> Result<NarDigest, StoreError> {
        let sink = BufWriter::with_capacity(256 * 1024, NarHasher::new(io::sink()));
        let sink = self.write_nar_node(root, sink)?;
        let hasher = sink
            .into_inner()
            .map_err(|e| StoreError::io("hash", "rendered NAR")(e.into_error()))?;
        let (_, hash, size) = hasher.finish();
        Ok(NarDigest { hash, size })
    }

    /// Looks up every object of the tree under `root`: pending ones are
    /// added to `set`, committed ones count as dedup hits (kept by a
    /// concurrent compaction), and absent ones are returned. Directories
    /// and blob indexes are read (verified) to find what lies below them.
    fn check_objects(
        &self,
        root: &Node,
        set: &mut CommitSet,
    ) -> Result<Vec<ObjectKey>, StoreError> {
        let objects = self.objects();
        let mut missing = Vec::new();
        let mut seen: HashSet<ObjectKey> = HashSet::new();
        let mut look = |key: ObjectKey, set: &mut CommitSet| -> Result<bool, StoreError> {
            if !seen.insert(key) {
                return Ok(false);
            }
            Ok(match objects.precheck(&key)? {
                Precheck::Pending => {
                    set.push(key);
                    true
                }
                Precheck::Committed => true,
                Precheck::Absent { .. } => {
                    missing.push(key);
                    false
                }
            })
        };
        let mut stack: Vec<Node> = vec![root.clone()];
        while let Some(node) = stack.pop() {
            match node {
                Node::Symlink { .. } => {}
                Node::File { digest, size, .. } => {
                    if !is_chunked(size) {
                        look(
                            ObjectKey {
                                kind: ObjectKind::Chunk,
                                digest: digest.digest(),
                            },
                            set,
                        )?;
                        continue;
                    }
                    let key = ObjectKey {
                        kind: ObjectKind::BlobIndex,
                        digest: digest.digest(),
                    };
                    if !look(key, set)? {
                        continue;
                    }
                    let index = objects.get_blob_index(digest)?;
                    if index.total_size() != size {
                        return Err(StoreError::Other(format!(
                            "blob index {digest} is {} bytes, the tree says {size}",
                            index.total_size()
                        )));
                    }
                    for c in index.chunks() {
                        look(
                            ObjectKey {
                                kind: ObjectKind::Chunk,
                                digest: c.digest.digest(),
                            },
                            set,
                        )?;
                    }
                }
                Node::Directory { digest, size } => {
                    let key = ObjectKey {
                        kind: ObjectKind::Directory,
                        digest: digest.digest(),
                    };
                    if !look(key, set)? {
                        continue;
                    }
                    let dir = objects.get_directory(DirectoryDigest::new(digest.digest()))?;
                    if dir.size() != size {
                        return Err(StoreError::Other(format!(
                            "directory {digest}: node says size {size}, object has {}",
                            dir.size()
                        )));
                    }
                    stack.extend(dir.iter().map(|(_, n)| n.clone()));
                }
            }
        }
        Ok(missing)
    }
}
