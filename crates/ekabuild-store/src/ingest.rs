//! NAR ingest: [`Store::add_nar`].

use std::io::{self, Read};

use ekabuild_core::{StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_db::{NewPath, PathState};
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

impl Store {
    /// Ingests a NAR stream as the content of `req.path`.
    ///
    /// One pass over the stream: [`NarReader`] parses it strictly under a
    /// [`NarHasher`] tee (narHash/narSize). Regular files go to
    /// [`ObjectStore::put_file`](crate::objects::ObjectStore::put_file)
    /// (chunked, deduplicated), symlinks become inline nodes, and
    /// `directory.v1` objects are stored bottom-up as each directory
    /// closes. The stream is consumed exactly up to the end of the NAR.
    ///
    /// Then the result is **verified** against `req.expected` and, for an
    /// already registered path, its registered narHash; on mismatch
    /// [`StoreError::NarMismatch`] is returned and nothing is registered
    /// (objects already written stay as unreferenced pack bytes, reclaimed
    /// by GC). Otherwise the commit follows the ordering contract: the
    /// packs are fsynced, then **one** DB write batch inserts the object
    /// rows and registers the path's root node (state cas-only, or
    /// unchanged if already registered).
    ///
    /// If the path already has a root node, the stream is only parsed and
    /// checked; nothing is written.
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
        let registered = existing.as_ref().map(|rec| NarDigest {
            hash: rec.info.info.nar_hash.clone(),
            size: rec.info.info.nar_size,
        });
        let new_info = match (&registered, &req.info) {
            (Some(_), _) => None,
            (None, Some(info)) => Some(info.clone()),
            (None, None) => return Err(StoreError::NotRegistered(req.path.to_string())),
        };

        let mut set = CommitSet::new();
        // Small NARs are not worth the hand-off, and while many NARs are
        // ingested at once the cores are busy anyway.
        let min = self.config().parallel_ingest_min;
        let active = self.ingest_pool().map(|p| p.enter());
        let parallel = self.ingest_pool().filter(|p| {
            may_parallelise
                && req.expected.as_ref().is_none_or(|e| e.size >= min)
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
        let actual = NarDigest { hash, size };
        if let Some(exp) = &req.expected {
            check(&req.path, exp, &actual)?;
        }
        if let Some(reg) = &registered {
            check(&req.path, reg, &actual)?;
        }

        // Steps 1-2 of the ordering contract: every uncommitted object this
        // path needs is now durable in the packs.
        let entries = self.objects().prepare_commit_set(&set)?;
        let db_root = root_from_node(&root);
        let path = req.path.clone();
        let nar = actual.clone();
        // Step 3: object rows and path rows in one batch.
        let entries = self.db().write(self.config().ingest_durability, move |t| {
            insert_object_rows(t.conn(), &entries)?;
            match new_info {
                None => t.set_root(&path, Some(&db_root))?,
                Some(mut info) => {
                    info.nar_hash = nar.hash.clone();
                    info.nar_size = nar.size;
                    let mut np = NewPath::new(
                        ValidPathInfo {
                            path: path.clone(),
                            info,
                        },
                        PathState::CasOnly,
                    );
                    np.root = Some(db_root);
                    t.register_valid_paths(&[np])?;
                }
            }
            clear_failure(t.conn(), path.base_name())?;
            Ok(entries)
        })?;
        self.objects().mark_committed(&entries);
        Ok(AddOutcome::Added {
            root,
            nar: actual,
            files: stats.files,
            new_objects: stats.new_objects,
            new_bytes: stats.new_bytes,
        })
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
