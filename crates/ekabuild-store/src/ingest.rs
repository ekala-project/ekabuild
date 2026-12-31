//! NAR ingest: [`Store::add_nar`], or in two steps [`Store::ingest_nar`]
//! then [`Store::register_ingested`]; build outputs:
//! [`Store::ingest_in_place`] then [`Store::commit_outputs`].

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::path::Path;

use ekabuild_core::{Realisation, StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_db::{Durability, NewPath, PathState};
use ekabuild_nar::{DumpOptions, DumpReader, Event, NarHasher, NarReader, NarTap, TapReader};
use ekacas::{Directory, Name, Node, SymlinkTarget};

use crate::error::{NarDigest, StoreError};
use crate::fsutil;
use crate::index_db::{clear_failure, insert_object_rows};
use crate::objects::{CommitSet, IngestLease};
use crate::pipeline::{HashTee, ParSink, SeqSink, SinkStats, TreeSink};
use crate::store::{Store, node_from_root, root_from_node};
use crate::writebehind::WriteBehindTicket;

/// What to ingest a NAR as ([`Store::add_nar`]).
#[derive(Debug, Clone)]
pub struct AddNar {
    /// The store path the NAR is the content of.
    pub path: StorePath,
    /// The narHash/narSize the stream must have, if known (e.g. from Nix's
    /// DB or a substituter's narinfo). On mismatch nothing is registered.
    pub expected: Option<NarDigest>,
    /// Metadata to register the path with if it is not registered yet. Its
    /// `nar_hash`/`nar_size` are replaced by the computed values. If `None`,
    /// the path must already be registered (e.g. by a metadata import),
    /// and the stream must then also match the *registered* narHash.
    pub info: Option<UnkeyedValidPathInfo>,
}

/// The result of [`Store::add_nar`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddOutcome {
    /// The content was ingested and the path's root node registered.
    Added {
        /// The root node.
        root: Node,
        /// The NAR's hash and size.
        nar: NarDigest,
        /// Regular files in the NAR.
        files: u64,
        /// Objects newly written to packs.
        new_objects: u64,
        /// Pack bytes newly written.
        new_bytes: u64,
    },
    /// The path already had content; the stream was parsed (and checked
    /// against `expected`) but nothing was written.
    AlreadyPresent {
        /// The existing root node.
        root: Node,
    },
}

impl AddOutcome {
    /// The root node.
    pub fn root(&self) -> &Node {
        match self {
            Self::Added { root, .. } | Self::AlreadyPresent { root } => root,
        }
    }
}

#[derive(Debug, Default)]
struct TreeStats {
    files: u64,
    new_objects: u64,
    new_bytes: u64,
}

fn check(path: &StorePath, expected: &NarDigest, actual: &NarDigest) -> Result<(), StoreError> {
    if expected != actual {
        return Err(StoreError::NarMismatch {
            path: path.base_name().to_owned(),
            expected: expected.clone(),
            actual: actual.clone(),
        });
    }
    Ok(())
}

/// A NAR whose objects are in the CAS (written to packs, not yet indexed)
/// but which is not registered as any path: the first half of
/// [`Store::add_nar`], from [`Store::ingest_nar`]. Nothing refers to it
/// until [`Store::register_ingested`]; dropping it leaves only
/// unreferenced pack bytes (reclaimed by compaction), exactly like a
/// failed verification.
#[derive(Debug)]
pub struct IngestedNar {
    root: Node,
    nar: NarDigest,
    stats: TreeStats,
    set: CommitSet,
    /// Held until the objects are committed with the path (or dropped):
    /// compaction must not drop committed objects this NAR deduplicated
    /// against.
    lease: IngestLease,
}

impl IngestedNar {
    /// The uncommitted objects the content needs.
    pub(crate) fn commit_set(&self) -> &CommitSet {
        &self.set
    }

    /// The root node of the content.
    pub fn root(&self) -> &Node {
        &self.root
    }

    /// The NAR's SHA-256 hash and size, as computed while ingesting.
    pub fn nar(&self) -> &NarDigest {
        &self.nar
    }

    /// Regular files in the NAR.
    pub fn files(&self) -> u64 {
        self.stats.files
    }

    /// Objects this ingest wrote (not already in the CAS).
    pub fn new_objects(&self) -> u64 {
        self.stats.new_objects
    }

    /// Pack bytes this ingest wrote (compressed).
    pub fn new_bytes(&self) -> u64 {
        self.stats.new_bytes
    }

    /// Fails with [`StoreError::NarMismatch`] unless the NAR is `expected`.
    pub fn verify(&self, path: &StorePath, expected: &NarDigest) -> Result<(), StoreError> {
        check(path, expected, &self.nar)
    }
}

/// A tree whose objects are all in the CAS (committed, or pending and
/// held by its lease), from [`Store::tree_in_cas`]: what a tree upload
/// (`ekabuild-trees`, `docs/m7-design.md` §7 item 5) registers instead of
/// an ingested NAR.
#[derive(Debug)]
pub struct CasTree {
    root: Node,
    set: CommitSet,
    lease: IngestLease,
}

impl CasTree {
    /// The tree's root.
    pub fn root(&self) -> &Node {
        &self.root
    }

    /// As an [`IngestedNar`] with `nar` as its narHash and narSize, to
    /// register through the same paths as an ingest
    /// ([`Store::add_deferred`], [`Store::register_ingested`]). The caller
    /// vouches that `nar` is the tree's: rendered from the CAS
    /// ([`Store::root_nar_digest`]), never a client's claim. Materialising
    /// reads (and verifies) every object again, and the write-behind
    /// recovery re-renders unsynced paths against `nar`.
    pub fn into_ingested(self, nar: NarDigest) -> IngestedNar {
        IngestedNar {
            root: self.root,
            nar,
            stats: TreeStats::default(),
            set: self.set,
            lease: self.lease,
        }
    }
}

impl Store {
    /// Whether every object of the tree `root` is in the CAS: `Err` with
    /// the missing keys, or the tree, its pending objects joined to its
    /// commit set and held (from before the check) against compaction.
    pub fn tree_in_cas(
        &self,
        root: &Node,
    ) -> Result<Result<CasTree, Vec<crate::objects::ObjectKey>>, StoreError> {
        let lease = self.objects().ingest_lease();
        let mut set = CommitSet::new();
        let missing = self.check_objects(root, &mut set)?;
        if !missing.is_empty() {
            return Ok(Err(missing));
        }
        Ok(Ok(CasTree {
            root: root.clone(),
            set,
            lease,
        }))
    }
}

/// How to register an [`IngestedNar`] ([`Store::register_ingested`]).
#[derive(Debug, Clone)]
pub struct Registration {
    /// The store path.
    pub path: StorePath,
    /// Metadata for the path. Its `nar_hash`/`nar_size` are replaced by the
    /// ingested NAR's. `None`: the path must already be registered (e.g. by
    /// a metadata import) with the same narHash.
    pub info: Option<UnkeyedValidPathInfo>,
    /// For a `.drv`: its statically known outputs, registered in the same
    /// write as the path.
    pub drv_outputs: BTreeMap<String, StorePath>,
}

impl Registration {
    /// A registration of `path` with `info` and no derivation outputs.
    pub fn new(path: StorePath, info: Option<UnkeyedValidPathInfo>) -> Self {
        Self {
            path,
            info,
            drv_outputs: BTreeMap::new(),
        }
    }
}

/// One output for [`Store::commit_outputs`].
#[derive(Debug)]
pub struct OutputCommit {
    /// Its metadata. `nar_hash`/`nar_size` are replaced by the ingested
    /// NAR's when there is `content`.
    pub info: ValidPathInfo,
    /// Its content, from [`Store::ingest_in_place`] on the tree now at
    /// `<store_dir>/<info.path>`. `None` if the path is already valid (a
    /// content-addressed output someone else produced, or a `--check`
    /// that only updates metadata): then only the metadata (narHash,
    /// narSize, ultimate, signatures, CA) is updated, as upstream's
    /// `registerValidPaths` does for a valid path.
    pub content: Option<IngestedNar>,
}

/// What the registration write found.
enum Registered {
    New,
    Present(Node),
}

impl Store {
    /// Ingests a NAR stream as the content of `req.path` and registers it:
    /// [`ingest_nar`](Self::ingest_nar), a check against `req.expected`,
    /// then [`register_ingested`](Self::register_ingested).
    ///
    /// If the path already has a root node, the stream is only parsed and
    /// checked against `req.expected`; nothing is written.
    pub fn add_nar<R: Read>(&self, reader: R, req: &AddNar) -> Result<AddOutcome, StoreError> {
        self.add_nar_with(reader, req, true)
    }

    /// [`add_nar`](Self::add_nar); `may_parallelise: false` forces the
    /// sequential path (the caller already keeps the cores busy).
    pub(crate) fn add_nar_with<R: Read>(
        &self,
        reader: R,
        req: &AddNar,
        may_parallelise: bool,
    ) -> Result<AddOutcome, StoreError> {
        let existing = self.db().path_info(&req.path)?;
        if let Some(rec) = &existing
            && let Some(root) = &rec.root
        {
            let actual = drain_nar(reader)?;
            if let Some(exp) = &req.expected {
                check(&req.path, exp, &actual)?;
            }
            return Ok(AddOutcome::AlreadyPresent {
                root: node_from_root(root)?,
            });
        }
        if existing.is_none() && req.info.is_none() {
            return Err(StoreError::NotRegistered(req.path.to_string()));
        }
        let ingested = self.ingest_nar_with(
            reader,
            req.expected.as_ref().map(|e| e.size),
            may_parallelise,
        )?;
        if let Some(exp) = &req.expected {
            ingested.verify(&req.path, exp)?;
        }
        self.register_ingested(
            ingested,
            &Registration::new(req.path.clone(), req.info.clone()),
        )
    }

    /// The first half of [`add_nar`](Self::add_nar): parses the NAR from
    /// `reader` and stores its content in the CAS, without registering
    /// anything. The caller can then check the result (narHash, content
    /// address, signatures, ...) before
    /// [`register_ingested`](Self::register_ingested).
    ///
    /// One pass over the stream: [`NarReader`] parses it strictly under a
    /// [`NarHasher`] tee (narHash/narSize). Regular files go to
    /// [`ObjectStore::put_file`](crate::objects::ObjectStore::put_file)
    /// (chunked, deduplicated), symlinks become inline nodes, and
    /// `directory.v1` objects are stored bottom-up as each directory
    /// closes. The stream is consumed exactly up to the end of the NAR.
    /// `size_hint` (the expected NAR size, if known) decides whether the
    /// NAR is worth ingesting in parallel.
    pub fn ingest_nar<R: Read>(
        &self,
        reader: R,
        size_hint: Option<u64>,
    ) -> Result<IngestedNar, StoreError> {
        self.ingest_nar_with(reader, size_hint, true)
    }

    fn ingest_nar_with<R: Read>(
        &self,
        reader: R,
        size_hint: Option<u64>,
        may_parallelise: bool,
    ) -> Result<IngestedNar, StoreError> {
        let lease = self.objects().ingest_lease();
        let mut set = CommitSet::new();
        // Small NARs are not worth the hand-off, and while many NARs are
        // ingested at once the cores are busy anyway.
        let min = self.config().parallel_ingest_min;
        let active = self.ingest_pool().map(|p| p.enter());
        let parallel = self.ingest_pool().filter(|p| {
            may_parallelise
                && size_hint.is_none_or(|s| s >= min)
                && active.as_ref().is_some_and(|(_, n)| p.has_room(*n))
        });
        let (root, stats, hash, size) = match parallel {
            Some(pool) => {
                let mut tee = HashTee::new(reader)?;
                let objects = self.objects_arc();
                let (root, stats) = std::thread::scope(|s| {
                    let sink = ParSink::new(s, objects, pool, &mut set)?;
                    self.ingest_tree(&mut tee, sink)
                })?;
                let (hash, size) = tee.finish()?;
                (root, stats, hash, size)
            }
            None => {
                let mut hasher = NarHasher::new(reader);
                let sink = SeqSink {
                    objects: self.objects(),
                    set: &mut set,
                    stats: SinkStats::default(),
                };
                let (root, stats) = self.ingest_tree(&mut hasher, sink)?;
                let (_, hash, size) = hasher.finish();
                (root, stats, hash, size)
            }
        };
        drop(active);
        let nar = NarDigest { hash, size };
        // Both computed here over the bytes just parsed and verified.
        self.note_root_nar(&root, &nar);
        Ok(IngestedNar {
            root,
            nar,
            stats,
            set,
            lease,
        })
    }

    /// The second half of [`add_nar`](Self::add_nar): registers an
    /// ingested NAR as `reg.path`, in state cas-only (call
    /// [`materialise`](Self::materialise) to make it valid).
    ///
    /// The commit follows the ordering contract: the packs are fsynced,
    /// then **one** DB write batch inserts the object rows and registers
    /// the path (with its root node and `reg.drv_outputs`):
    ///
    /// - not registered: inserted (`reg.info` is required);
    /// - registered but still cas-only, with `reg.info`: the row is
    ///   **overwritten** (metadata, references, derivation outputs, root),
    ///   so a path whose materialisation failed earlier takes the metadata
    ///   of this add, not that of the failed attempt;
    /// - otherwise (valid, or no `reg.info`): the ingested NAR must match
    ///   the registered narHash ([`StoreError::NarMismatch`]); a missing
    ///   root node is set, an existing one is kept
    ///   ([`AddOutcome::AlreadyPresent`]).
    pub fn register_ingested(
        &self,
        ingested: IngestedNar,
        reg: &Registration,
    ) -> Result<AddOutcome, StoreError> {
        let mut out = self.register_ingested_batch(vec![(ingested, reg.clone())])?;
        out.pop()
            .unwrap_or_else(|| Err(StoreError::Other("internal: empty batch result".into())))
    }

    /// [`register_ingested`](Self::register_ingested) for several NARs at
    /// once, with one pack sync and **one** DB write batch for all of them
    /// (group commit, e.g. for `AddMultipleToStore`). Items are registered
    /// in order, so a path may refer to an earlier one. The outer error is
    /// a failure of the batch as a whole (nothing registered); the inner
    /// results are per item, as `register_ingested` would give them.
    pub fn register_ingested_batch(
        &self,
        items: Vec<(IngestedNar, Registration)>,
    ) -> Result<Vec<Result<AddOutcome, StoreError>>, StoreError> {
        self.register_batch_inner(items, None, false)
    }

    /// [`register_ingested`](Self::register_ingested) for a **deferred**
    /// add ([`crate::writebehind`]): the packs are not synced, the write is
    /// relaxed, and the same transaction records the path as unsynced
    /// (with `store_dir`, where it is about to be materialised with
    /// [`materialise_deferred`](Self::materialise_deferred)). Drop the
    /// returned ticket once the path is materialised or its registration
    /// rolled back; the write-behind flusher then makes it durable. With
    /// no ticket (a store dir that is not UTF-8) the registration was
    /// synchronous, as [`register_ingested`](Self::register_ingested).
    pub fn register_ingested_deferred(
        &self,
        ingested: IngestedNar,
        reg: &Registration,
        store_dir: &Path,
    ) -> Result<(AddOutcome, Option<WriteBehindTicket>), StoreError> {
        let Some(mut ticket) = self.write_behind().begin(reg.path.base_name(), store_dir)? else {
            return Ok((self.register_ingested(ingested, reg)?, None));
        };
        ticket.set_bytes(ingested.nar.size);
        let mut out =
            self.register_batch_inner(vec![(ingested, reg.clone())], Some(&ticket), false)?;
        let outcome = out
            .pop()
            .unwrap_or_else(|| Err(StoreError::Other("internal: empty batch result".into())))?;
        Ok((outcome, Some(ticket)))
    }

    /// With `valid`, each path registered is also made valid in the same
    /// write (its tree is already published: [`Store::add_deferred`]).
    pub(crate) fn register_batch_inner(
        &self,
        items: Vec<(IngestedNar, Registration)>,
        deferred: Option<&WriteBehindTicket>,
        valid: bool,
    ) -> Result<Vec<Result<AddOutcome, StoreError>>, StoreError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        // Steps 1-2 of the ordering contract: every uncommitted object these
        // paths need is now durable in the packs (one sync for the batch).
        // A deferred add leaves that to the write-behind flusher; its
        // `unsynced_paths` row, in the same transaction, makes the open-time
        // check verify it after a crash.
        let mut all = CommitSet::new();
        for (ing, _) in &items {
            all.extend_from(&ing.set);
        }
        let entries = match deferred {
            None => self.objects().prepare_commit_set(&all)?,
            Some(_) => self.objects().pending_entries(&all),
        };
        let durability = match deferred {
            None => self.config().ingest_durability,
            Some(_) => Durability::Relaxed,
        };
        let initial = if valid {
            PathState::Materialised
        } else {
            PathState::CasOnly
        };
        let unsynced = deferred.map(|t| {
            (
                t.base_name().to_owned(),
                t.store_dir_str().to_owned(),
                t.seq() as i64,
            )
        });
        let mut rows = Vec::with_capacity(items.len());
        let mut kept = Vec::with_capacity(items.len());
        for (ingested, reg) in items {
            let IngestedNar {
                root,
                nar,
                stats,
                set: _,
                lease,
            } = ingested;
            rows.push((
                reg.path.clone(),
                reg.info.clone(),
                reg.drv_outputs.clone(),
                root_from_node(&root),
                nar.clone(),
                // The persistent `(root -> hash)` rows (concern 204): the
                // narHash this ingest computed, and what else the daemon
                // computed for the root; written with the path row.
                self.root_hashes().rows_for(&root, Some(&nar)),
            ));
            kept.push((root, nar, stats, lease));
        }
        // Step 3: object rows and path rows in one batch.
        let (entries, outcomes) = self.db().write(durability, move |t| {
            insert_object_rows(t.conn(), &entries)?;
            if let Some((name, dir, seq)) = &unsynced {
                t.conn()
                    .prepare_cached(
                        "insert or replace into unsynced_paths (base_name, store_dir, seq) \
                         values (?1, ?2, ?3)",
                    )?
                    .execute(rusqlite::params![name, dir, seq])?;
            }
            let mut outcomes = Vec::with_capacity(rows.len());
            for (path, info, drv_outputs, db_root, actual, cache_rows) in &rows {
                let outcome =
                    register_row(t, path, info.clone(), drv_outputs, db_root, actual, initial)?;
                if outcome.is_ok() {
                    clear_failure(t.conn(), path.base_name())?;
                    crate::manifest::insert_root_hash_rows(t.conn(), cache_rows);
                }
                outcomes.push(outcome);
            }
            // Object rows are committed either way: they are valid objects.
            Ok((entries, outcomes))
        })?;
        self.objects().mark_committed(&entries);
        Ok(outcomes
            .into_iter()
            .zip(kept)
            .map(|(outcome, (root, nar, stats, _lease))| {
                Ok(match outcome? {
                    Registered::Present(root) => AddOutcome::AlreadyPresent { root },
                    Registered::New => AddOutcome::Added {
                        root,
                        nar,
                        files: stats.files,
                        new_objects: stats.new_objects,
                        new_bytes: stats.new_bytes,
                    },
                })
            })
            .collect())
    }

    /// Ingests the tree already at `<store_dir>/<path>` into the CAS, in
    /// place: no copy, nothing registered (the first half of registering a
    /// build output; then [`commit_outputs`](Self::commit_outputs)).
    ///
    /// The tree is serialised by a dirfd walk ([`DumpReader`], never
    /// following a symlink) that must find it in canonical store form
    /// (modes 0444/0555, mtime 1): the caller canonicalises first. One read
    /// of each file computes narHash/narSize, the BLAKE3 digests and the
    /// chunks; `tap` sees the same NAR stream (a reference scanner, a
    /// masked hash), so a build output needs no separate pass for those.
    ///
    /// The objects are written to packs but stay pending until the commit;
    /// dropping the result leaves only unreferenced pack bytes.
    pub fn ingest_in_place(
        &self,
        store_dir: &Path,
        path: &StorePath,
        tap: Option<&mut dyn NarTap>,
    ) -> Result<IngestedNar, StoreError> {
        self.check_writable_store_dir(store_dir)?;
        let sfd = fsutil::open_dir(store_dir).map_err(StoreError::io("open", store_dir))?;
        let reader = DumpReader::new(
            sfd.as_fd(),
            path.base_name().as_bytes(),
            DumpOptions {
                require_canonical: true,
            },
        )
        .map_err(StoreError::io("open", store_dir.join(path.base_name())))?;
        match tap {
            Some(t) => self.ingest_nar_with(TapReader::new(reader, t), None, true),
            None => self.ingest_nar_with(reader, None, true),
        }
    }

    /// Registers the outputs of a build as valid, in **one** durable DB
    /// transaction, together with `realisations`.
    ///
    /// "Valid ⇒ materialised" holds because every output with `content`
    /// is already in place under `store_dir` (it was ingested there by
    /// [`ingest_in_place`](Self::ingest_in_place)): the order is
    ///
    /// 1. the packs holding the outputs' new objects are fsynced;
    /// 2. `syncfs` on the store dir's filesystem makes the trees (written
    ///    by the builder, then canonicalised) durable;
    /// 3. one durable write batch inserts the object rows, registers every
    ///    output in state materialised with its root node, references
    ///    (which may point within the batch; a cycle fails the whole
    ///    batch), deriver, signatures and CA, and the realisations.
    ///
    /// A crash before step 3 leaves present-but-invalid trees, which the
    /// next build of the path deletes ([`remove_invalid_path`]) and the
    /// garbage collector removes. An output previously registered cas-only
    /// (e.g. a failed materialisation) is overwritten with this metadata.
    /// An output without `content` must already be valid.
    ///
    /// [`remove_invalid_path`]: Self::remove_invalid_path
    pub fn commit_outputs(
        &self,
        store_dir: &Path,
        outs: Vec<OutputCommit>,
        realisations: Vec<Realisation>,
    ) -> Result<(), StoreError> {
        let outs = outs.into_iter().map(|o| (o, BTreeMap::new())).collect();
        self.commit_outputs_with_drv_outputs(store_dir, outs, realisations)
    }

    /// [`commit_outputs`](Self::commit_outputs), with each path's derivation
    /// outputs (`DerivationOutputs`, for a `.drv`), as the owner-mode
    /// takeover registers C++ Nix's paths (`crate::takeover`).
    pub fn commit_outputs_with_drv_outputs(
        &self,
        store_dir: &Path,
        outs: Vec<(OutputCommit, BTreeMap<String, StorePath>)>,
        realisations: Vec<Realisation>,
    ) -> Result<(), StoreError> {
        self.check_writable_store_dir(store_dir)?;
        // No output becomes durably valid before a deferred add it may
        // refer to (`crate::writebehind`).
        self.write_behind().flush_completed()?;
        // Paths without content must already be valid.
        for (o, _) in outs.iter().filter(|(o, _)| o.content.is_none()) {
            match self.path_record(&o.info.path)? {
                Some(rec) if rec.state == PathState::Materialised => {}
                _ => {
                    return Err(StoreError::Other(format!(
                        "cannot register '{}' without content: it is not valid",
                        o.info.path
                    )));
                }
            }
        }
        let mut entries = Vec::new();
        let mut rows = Vec::with_capacity(outs.len());
        // Released after the commit, with the objects referenced.
        let mut leases = Vec::with_capacity(outs.len());
        for (o, drv_outputs) in outs {
            let OutputCommit { mut info, content } = o;
            let mut np_root = None;
            if let Some(ing) = content {
                info.info.nar_hash = ing.nar.hash.clone();
                info.info.nar_size = ing.nar.size;
                // Step 1 of the ordering contract.
                entries.extend(self.objects().prepare_commit_set(&ing.set)?);
                np_root = Some(root_from_node(&ing.root));
                leases.push(ing.lease);
            }
            let mut np = NewPath::new(info, PathState::Materialised);
            np.root = np_root;
            np.drv_outputs = drv_outputs;
            rows.push(np);
        }
        // Step 2: the in-place trees.
        let sfd = fsutil::open_dir(store_dir).map_err(StoreError::io("open", store_dir))?;
        self.syncfs(sfd.as_fd())
            .map_err(StoreError::io("syncfs", store_dir))?;
        // Step 3.
        let entries = self.db().write(Durability::Durable, move |t| {
            insert_object_rows(t.conn(), &entries)?;
            let mut replace = Vec::new();
            for np in &rows {
                match t.path_info(&np.info.path)? {
                    Some(rec) if rec.state != PathState::Materialised && np.root.is_some() => {
                        replace.push(np);
                    }
                    _ => {}
                }
            }
            // Inserts new rows and updates existing ones' metadata (and root);
            // references may point within the batch.
            t.register_valid_paths(&rows)?;
            // Rows that were not valid take this build's metadata entirely.
            for np in replace {
                t.replace_path(np)?;
            }
            for np in &rows {
                if np.root.is_some() {
                    t.set_state(&np.info.path, PathState::Materialised)?;
                }
                clear_failure(t.conn(), np.info.path.base_name())?;
            }
            for r in &realisations {
                t.register_realisation(r, &BTreeSet::new())?;
            }
            Ok(entries)
        })?;
        self.objects().mark_committed(&entries);
        drop(leases);
        Ok(())
    }

    /// Rolls back the registration of a path that never became valid
    /// (state cas-only), e.g. after its materialisation failed. Returns
    /// whether a row was removed; a valid path is never touched. Fails with
    /// the DB's `PathInUse` if another registered path refers to it.
    pub fn unregister_cas_only(&self, path: &StorePath) -> Result<bool, StoreError> {
        let path = path.clone();
        Ok(self
            .db()
            .write(Durability::Relaxed, move |t| match t.path_info(&path)? {
                Some(rec) if rec.state == PathState::CasOnly => {
                    Ok(t.delete_paths(std::slice::from_ref(&path))? > 0)
                }
                _ => Ok(false),
            })?)
    }

    /// Parses one NAR from `reader`, storing its objects through `sink`;
    /// returns the root node. Objects are left pending.
    fn ingest_tree<R: Read, S: TreeSink>(
        &self,
        reader: R,
        mut sink: S,
    ) -> Result<(Node, TreeStats), StoreError> {
        let mut nar = NarReader::new(reader);
        let mut stats = TreeStats::default();
        // Open directories, each with its name in its parent (None: root).
        let mut stack: Vec<(Option<Name>, Directory)> = Vec::new();
        let mut entry: Option<Name> = None;
        let mut root = None;
        while let Some(ev) = nar.next_event()? {
            let (name, node) = match ev {
                Event::Directory => {
                    stack.push((entry.take(), Directory::new()));
                    continue;
                }
                Event::Entry { name } => {
                    entry =
                        Some(Name::new(name).map_err(|e| StoreError::InvalidEntry(e.to_string()))?);
                    continue;
                }
                Event::File { executable, size } => {
                    let digest = sink.file(nar.contents(), size)?;
                    stats.files += 1;
                    (
                        entry.take(),
                        Node::File {
                            digest,
                            size,
                            executable,
                        },
                    )
                }
                Event::Symlink { target } => {
                    let target = SymlinkTarget::new(target)
                        .map_err(|e| StoreError::InvalidEntry(e.to_string()))?;
                    (entry.take(), Node::Symlink { target })
                }
                Event::EndDirectory => {
                    let (name, dir) = stack
                        .pop()
                        .ok_or_else(|| StoreError::Other("NAR: unbalanced directory".into()))?;
                    let digest = sink.directory(&dir)?;
                    (
                        name,
                        Node::Directory {
                            digest,
                            size: dir.size(),
                        },
                    )
                }
            };
            match stack.last_mut() {
                Some((_, dir)) => {
                    let name =
                        name.ok_or_else(|| StoreError::Other("NAR: entry without name".into()))?;
                    dir.insert(name, node)
                        .map_err(|e| StoreError::InvalidEntry(e.to_string()))?;
                }
                None => root = Some(node),
            }
        }
        let root = root.ok_or_else(|| StoreError::Other("NAR: no root node".into()))?;
        let s = sink.finish()?;
        stats.new_objects = s.new_objects;
        stats.new_bytes = s.new_bytes;
        Ok((root, stats))
    }
}

/// Registers one ingested NAR in the write batch `t` (see
/// [`Store::register_ingested`]). The outer error aborts the batch.
fn register_row(
    t: &ekabuild_db::WriteTx<'_>,
    path: &StorePath,
    info: Option<UnkeyedValidPathInfo>,
    drv_outputs: &BTreeMap<String, StorePath>,
    db_root: &ekabuild_db::RootNode,
    actual: &NarDigest,
    initial: PathState,
) -> Result<Result<Registered, StoreError>, ekabuild_db::DbError> {
    let existing = t.path_info(path)?;
    let new_row = |mut info: UnkeyedValidPathInfo| {
        info.nar_hash = actual.hash.clone();
        info.nar_size = actual.size;
        let mut np = NewPath::new(
            ValidPathInfo {
                path: path.clone(),
                info,
            },
            initial,
        );
        np.root = Some(db_root.clone());
        np.drv_outputs = drv_outputs.clone();
        np
    };
    Ok(match (existing, info) {
        (None, Some(info)) => {
            t.register_valid_paths(&[new_row(info)])?;
            Ok(Registered::New)
        }
        (None, None) => Err(StoreError::NotRegistered(path.to_string())),
        (Some(rec), Some(info)) if rec.state == PathState::CasOnly => {
            t.replace_path(&new_row(info))?;
            Ok(Registered::New)
        }
        (Some(rec), _) => {
            let registered = NarDigest {
                hash: rec.info.info.nar_hash.clone(),
                size: rec.info.info.nar_size,
            };
            let ok = check(path, &registered, actual);
            if ok.is_ok() && initial == PathState::Materialised && rec.state != initial {
                t.set_state(path, initial)?;
            }
            match ok {
                Err(e) => Err(e),
                Ok(()) => match &rec.root {
                    Some(r) => node_from_root(r).map(Registered::Present),
                    None => {
                        t.set_root(path, Some(db_root))?;
                        Ok(Registered::New)
                    }
                },
            }
        }
    })
}

/// Parses a NAR without storing anything; returns its hash and size.
fn drain_nar<R: Read>(reader: R) -> Result<NarDigest, StoreError> {
    let mut hasher = NarHasher::new(reader);
    {
        let mut nar = NarReader::new(&mut hasher);
        while let Some(ev) = nar.next_event()? {
            if let Event::File { .. } = ev {
                io::copy(&mut nar.contents(), &mut io::sink())
                    .map_err(|e| StoreError::Nar(ekabuild_nar::NarError::from_io(e)))?;
            }
        }
    }
    let (_, hash, size) = hasher.finish();
    Ok(NarDigest { hash, size })
}
