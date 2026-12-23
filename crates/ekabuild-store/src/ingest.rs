//! NAR ingest: [`Store::add_nar`], or in two steps [`Store::ingest_nar`]
//! then [`Store::register_ingested`].

use std::collections::BTreeMap;
use std::io::{self, Read};

use ekabuild_core::{StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_db::{Durability, NewPath, PathState};
use ekabuild_nar::{Event, NarHasher, NarReader};
use ekacas::{Directory, Name, Node, SymlinkTarget};

use crate::error::{NarDigest, StoreError};
use crate::index_db::{clear_failure, insert_object_rows};
use crate::objects::CommitSet;
use crate::pipeline::{HashTee, ParSink, SeqSink, SinkStats, TreeSink};
use crate::store::{Store, node_from_root, root_from_node};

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
}

impl IngestedNar {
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

    /// Fails with [`StoreError::NarMismatch`] unless the NAR is `expected`.
    pub fn verify(&self, path: &StorePath, expected: &NarDigest) -> Result<(), StoreError> {
        check(path, expected, &self.nar)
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
        Ok(IngestedNar {
            root,
            nar: NarDigest { hash, size },
            stats,
            set,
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
        let IngestedNar {
            root,
            nar,
            stats,
            set,
        } = ingested;
        // Steps 1-2 of the ordering contract: every uncommitted object this
        // path needs is now durable in the packs.
        let entries = self.objects().prepare_commit_set(&set)?;
        let db_root = root_from_node(&root);
        let path = reg.path.clone();
        let info = reg.info.clone();
        let drv_outputs = reg.drv_outputs.clone();
        let actual = nar.clone();
        // Step 3: object rows and path rows in one batch.
        let (entries, outcome) = self.db().write(self.config().ingest_durability, move |t| {
            insert_object_rows(t.conn(), &entries)?;
            let existing = t.path_info(&path)?;
            let new_row = |mut info: UnkeyedValidPathInfo| {
                info.nar_hash = actual.hash.clone();
                info.nar_size = actual.size;
                let mut np = NewPath::new(
                    ValidPathInfo {
                        path: path.clone(),
                        info,
                    },
                    PathState::CasOnly,
                );
                np.root = Some(db_root.clone());
                np.drv_outputs = drv_outputs.clone();
                np
            };
            let outcome = match (existing, info) {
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
                    match check(&path, &registered, &actual) {
                        Err(e) => Err(e),
                        Ok(()) => match &rec.root {
                            Some(r) => node_from_root(r).map(Registered::Present),
                            None => {
                                t.set_root(&path, Some(&db_root))?;
                                Ok(Registered::New)
                            }
                        },
                    }
                }
            };
            if outcome.is_ok() {
                clear_failure(t.conn(), path.base_name())?;
            }
            // Object rows are committed either way: they are valid objects.
            Ok((entries, outcome))
        })?;
        self.objects().mark_committed(&entries);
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
