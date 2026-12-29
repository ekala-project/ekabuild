//! The interface to the local store that substitution writes into.
//!
//! The daemon implements [`NarSink`] on top of `ekabuild-store`; this crate
//! only needs validity checks and a two-phase NAR ingest.
//!
//! # Commit protocol
//!
//! For each path, [`NarSink::begin`] is called with the metadata that will
//! be registered. The decompressed NAR is then passed to
//! [`NarIngest::write`] in order. When the whole download has been read:
//!
//! 1. `FileHash`/`FileSize` of the downloaded bytes, `NarHash`/`NarSize` of
//!    the NAR and (for `nar`, `flat` and `text` content addresses) the CA
//!    hash are checked;
//! 2. only then are the last [`TAIL_HOLDBACK`] bytes of the NAR written,
//!    followed by [`NarIngest::commit`] with the [`VerifiedNar`];
//! 3. on any failure [`NarIngest::abort`] is called instead, and the held
//!    back tail is **never** written.
//!
//! The holdback means that an ingest which parses the NAR incrementally
//! (and would register the path as soon as the NAR's closing `)` arrives)
//! cannot complete a NAR that failed verification: the NAR's final tokens
//! are inside the tail. Such an ingest may therefore be an adapter over a
//! one-shot `add_nar(reader)` API, as long as it registers only after
//! consuming the complete NAR.

use std::collections::BTreeSet;
use std::sync::Arc;

use bytes::Bytes;
use ekabuild_core::{Hash, StorePath, ValidPathInfo};
use ekacas::pack::{ObjectKind, RecordHeader};
use ekacas::{BlobDigest, Digest, Node};

use crate::error::{SinkError, SubstError};

/// Bytes at the end of a NAR that are only delivered after verification.
/// A NAR always ends with the root's `)` token (16 bytes); 64 covers that
/// with margin.
pub const TAIL_HOLDBACK: usize = 64;

/// The outcome of a verified download, handed to [`NarIngest::commit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNar {
    /// The NAR hash, computed with the narinfo's `NarHash` algorithm (in
    /// practice SHA-256); equal to the expected one.
    pub nar_hash: Hash,
    /// NAR size in bytes; equal to the expected one.
    pub nar_size: u64,
    /// Hash of the downloaded file (the narinfo's `FileHash` algorithm, or
    /// SHA-256 when it had none).
    pub file_hash: Hash,
    /// Bytes downloaded.
    pub file_size: u64,
    /// Whether the path's content address (if any) was checked against
    /// the content. `false` for paths without CA and for `git:` CAs, which
    /// the sink must check itself if it relies on them.
    pub ca_verified: bool,
}

/// The local store, as seen by the substituter. Methods are called from
/// blocking threads (`spawn_blocking`), never on the async runtime.
pub trait NarSink: Send + Sync + 'static {
    /// Whether `path` is valid (registered with content) locally.
    fn is_valid(&self, path: &StorePath) -> Result<bool, SinkError>;

    /// Start receiving the NAR of `info.path`. `info` is what should be
    /// registered on commit (from the narinfo; `ultimate` false,
    /// `registration_time` 0 for the store to fill in).
    ///
    /// Returns `Ok(None)` if the path is already valid (e.g. another
    /// substitution finished first): nothing is downloaded then. The sink
    /// is responsible for locking the path against concurrent writers.
    fn begin(&self, info: &ValidPathInfo) -> Result<Option<Box<dyn NarIngest>>, SinkError>;

    /// The same store as a [`CasSink`], if it can ingest CAS objects
    /// (chunk-level substitution, `docs/m4-design.md` §5). The default is
    /// `None`: only NARs are substituted.
    fn as_cas_sink(self: Arc<Self>) -> Option<Arc<dyn CasSink>> {
        None
    }

    /// A path this store can make valid again **without any download**
    /// (the daemon's cold tier, `docs/m4-design.md` §6): its metadata, or
    /// `None`. Such a path is tried before every cache and without a
    /// signature check (it was valid in this very store before; its
    /// narHash is re-verified when it is restored). The default is `None`.
    fn local_info(&self, path: &StorePath) -> Result<Option<ValidPathInfo>, SinkError> {
        let _ = path;
        Ok(None)
    }

    /// Restores a path that [`local_info`](Self::local_info) offered,
    /// together with those of its references that are local too. Returns
    /// `false`, registering nothing for `path`, when a reference is
    /// neither valid nor local, or the local copy is gone or unusable: the
    /// substituter then substitutes the references and asks again, or
    /// falls back to the caches. The sink locks and temp-roots what it
    /// restores.
    fn adopt_local(&self, path: &StorePath) -> Result<bool, SinkError> {
        let _ = path;
        Ok(false)
    }

    /// A download of `path` from `cache` (its NAR of `nar_size` bytes, or
    /// its CAS objects) starts: what upstream reports as an
    /// `actSubstitute` activity with an `actCopyPath` child
    /// (`nix:src/libstore/build/store-object-substitution-goal.cc`,
    /// `copyStorePath` in `nix:src/libstore/store-api.cc`). The returned
    /// handle gets the NAR progress and is dropped when the attempt ends.
    /// `file_size`: the bytes to download, if known (a narinfo's
    /// `FileSize`; upstream's `expectedDownloadSize`). Unlike the other
    /// methods, called on the async runtime: it must not block. The
    /// default reports nothing.
    fn copy_started(
        &self,
        path: &StorePath,
        cache: &str,
        nar_size: u64,
        file_size: Option<u64>,
    ) -> Option<Arc<dyn CopyProgress>> {
        let _ = (path, cache, nar_size, file_size);
        None
    }
}

/// Progress of one path's download ([`NarSink::copy_started`]). Must not
/// block.
pub trait CopyProgress: Send + Sync {
    /// `done` of `total` NAR bytes received (upstream `act.progress(total,
    /// narSize)`, a `resProgress` result).
    fn progress(&self, done: u64, total: u64);

    /// The id of its `actCopyPath` in [`crate::activity`]'s scope: the
    /// parent of the downloads (0: none).
    fn activity(&self) -> u64 {
        0
    }

    /// The path was substituted by this attempt (before the handle is
    /// dropped); an attempt dropped without it failed or found the path
    /// valid.
    fn succeeded(&self) {}
}

/// A [`NarIngest`] that reports the bytes written to a [`CopyProgress`],
/// at most every 100 ms (and once complete, before the commit).
pub(crate) struct CountingIngest {
    pub(crate) inner: Box<dyn NarIngest>,
    pub(crate) progress: Arc<dyn CopyProgress>,
    pub(crate) done: u64,
    pub(crate) total: u64,
    pub(crate) last: std::time::Instant,
}

impl NarIngest for CountingIngest {
    fn write(&mut self, data: &[u8]) -> Result<(), SinkError> {
        self.inner.write(data)?;
        self.done += data.len() as u64;
        if self.last.elapsed() >= std::time::Duration::from_millis(100) {
            self.last = std::time::Instant::now();
            self.progress.progress(self.done, self.total);
        }
        Ok(())
    }

    fn commit(self: Box<Self>, verified: &VerifiedNar) -> Result<(), SinkError> {
        self.progress.progress(self.done, self.total);
        self.inner.commit(verified)
    }

    fn abort(self: Box<Self>, reason: &SubstError) {
        self.inner.abort(reason)
    }
}

/// [`Substituted::cache`](crate::Substituted::cache) of a path restored by
/// [`NarSink::adopt_local`].
pub const LOCAL_SOURCE: &str = "local cold tier";

/// One NAR being received; see the [module docs](self) for the protocol.
pub trait NarIngest: Send {
    /// More NAR bytes, in order.
    fn write(&mut self, data: &[u8]) -> Result<(), SinkError>;

    /// Every check passed and all bytes were written: make the path valid.
    fn commit(self: Box<Self>, verified: &VerifiedNar) -> Result<(), SinkError>;

    /// The transfer or a check failed: discard everything written so far.
    fn abort(self: Box<Self>, reason: &SubstError);
}

// --- CAS substitution ----------------------------------------------------

/// An object key: `(kind, digest)`, as in the local index and in pack
/// records.
pub type ObjectKey = (ObjectKind, Digest);

/// One pack record (`EKOB`, `crates/ekacas/FORMATS.md` §2) fetched from a
/// cache and **verified**: it parsed strictly, its payload decompressed
/// within `raw_len`, BLAKE3 matched its digest (or the blob-index `check`),
/// and its kind and digest are those that were requested. Only this crate
/// creates them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRecord {
    header: RecordHeader,
    bytes: Bytes,
}

impl VerifiedRecord {
    pub(crate) fn new(header: RecordHeader, bytes: Bytes) -> Self {
        Self { header, bytes }
    }

    /// The parsed record header.
    pub fn header(&self) -> &RecordHeader {
        &self.header
    }

    /// The object key.
    pub fn key(&self) -> ObjectKey {
        (self.header.kind, self.header.digest)
    }

    /// The whole record (header and stored data), to be appended verbatim.
    pub fn bytes(&self) -> &Bytes {
        &self.bytes
    }
}

/// What a CAS-substituted path registers: the signed statement as path
/// info, the root of its tree, and its `CASSig`s (kept so the store can
/// re-serve them, `path_cas_sigs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasPathInfo {
    /// As for [`NarSink::begin`]: `ultimate` false, `registration_time` 0.
    pub info: ValidPathInfo,
    /// The root of the path's Merkle tree.
    pub root: Node,
    /// `CASSig`s in text form (`<key name>:<base64>`).
    pub cas_sigs: BTreeSet<String>,
}

/// The NAR a [`TreeAdopt::prepare`] rendered from the CAS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedNar {
    /// SHA-256 of the rendered NAR.
    pub nar_hash: Hash,
    /// Its size.
    pub nar_size: u64,
}

/// What was verified before [`TreeAdopt::commit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTree {
    /// The signed narHash, equal to the rendered one.
    pub nar_hash: Hash,
    /// The signed narSize, equal to the rendered one.
    pub nar_size: u64,
    /// Whether a `nar:sha256` content address was checked (its hash is the
    /// narHash). `false` for paths without CA and for other CA methods,
    /// which are only substituted by CAS when signed.
    pub ca_verified: bool,
}

/// A local store that can be substituted into object by object
/// (`docs/m4-design.md` §5.2–5.3). Methods are called from blocking
/// threads, never on the async runtime.
///
/// # Protocol
///
/// 1. [`CasSink::cas_session`] opens a session. While it lives, every
///    object that [`CasSession::contains`] reported present (including
///    objects only pending, and dead objects still retained) is pinned:
///    compaction must not drop it (`IngestLease`).
/// 2. [`CasSession::ingest_records`] appends verified records verbatim and
///    leaves them pending. It must be idempotent: a record already present
///    (committed, or pending from any session) is skipped. Records of one
///    path may arrive through another path's session (fetches are
///    de-duplicated daemon-wide); they belong to the store, not to the
///    session.
/// 3. [`CasSession::begin_adopt`] starts committing a path whose objects
///    are all present; then [`TreeAdopt::prepare`] materialises the tree
///    into staging while rendering its NAR into SHA-256, and returns the
///    hash and size. The substituter compares them with the signed
///    statement; meanwhile it substitutes the path's references.
/// 4. [`TreeAdopt::commit`] publishes the path (rename, registration,
///    durable write, and every object of the tree committed, whichever
///    session ingested it) once the references are valid. **The sink must
///    itself refuse to commit unless the hash and size it rendered equal
///    `info.nar_hash`/`nar_size`**; the substituter never commits after a
///    mismatch, but the check belongs to the store (§2.7 step 4).
/// 5. On any failure [`TreeAdopt::abort`] is called instead: staging is
///    dropped and nothing is registered. Objects ingested so far stay (they
///    are content-addressed).
pub trait CasSink: NarSink {
    /// Open a session (an ingest lease).
    fn cas_session(&self) -> Result<Arc<dyn CasSession>, SinkError>;

    /// Every valid path, to find the base path of an `ekm.v2` manifest
    /// (M7c, [`crate::cas`]): the same package in the generation this store
    /// holds. The default is none, so only complete manifests are used.
    fn local_paths(&self) -> Result<Vec<StorePath>, SinkError> {
        Ok(Vec::new())
    }
}

/// One CAS substitution session; see [`CasSink`]. Dropping it releases the
/// lease.
pub trait CasSession: Send + Sync {
    /// For each key, whether the object is present locally (committed or
    /// pending). Present objects are pinned until the session is dropped.
    fn contains(&self, keys: &[ObjectKey]) -> Result<Vec<bool>, SinkError>;

    /// Append verified records verbatim, pending (idempotent).
    fn ingest_records(&self, records: &[VerifiedRecord]) -> Result<(), SinkError>;

    /// Start adopting `path`. `Ok(None)` if the path is already valid. The
    /// sink locks the path against concurrent writers.
    fn begin_adopt(&self, path: &CasPathInfo) -> Result<Option<Box<dyn TreeAdopt>>, SinkError>;

    /// The whole content of blob `digest` from the local CAS, **verified**
    /// (it re-hashes to `digest`), if every object of it is present and it
    /// is at most `max_len` bytes; `Ok(None)` otherwise. The base of a byte
    /// delta (M4b, [`crate::cas::delta`]); callers first pin the blob with
    /// [`contains`](Self::contains). The default has no local content, so
    /// deltas are never used.
    fn read_blob(&self, digest: BlobDigest, max_len: u64) -> Result<Option<Vec<u8>>, SinkError> {
        let _ = (digest, max_len);
        Ok(None)
    }
}

/// One path being adopted from the CAS; see [`CasSink`].
pub trait TreeAdopt: Send {
    /// Materialise the tree into staging while rendering its NAR; return
    /// the rendered hash (SHA-256) and size. Must not make the path
    /// visible. A missing object is an error.
    fn prepare(&mut self) -> Result<RenderedNar, SinkError>;

    /// The rendered NAR matched and the references are valid: make the
    /// path valid. Must fail without registering anything if what
    /// [`prepare`](Self::prepare) rendered differs from `verified` or
    /// from the path info given to [`CasSession::begin_adopt`].
    fn commit(self: Box<Self>, verified: &VerifiedTree) -> Result<(), SinkError>;

    /// Drop staging; register nothing.
    fn abort(self: Box<Self>, reason: &SubstError);

    /// Whether [`submit`](Self::submit) may be called **before the
    /// references are valid**, once each of them that is not valid has
    /// itself been submitted (by this sink) earlier. The sink then commits
    /// submitted paths in submission order, in group commits, registering a
    /// path only together with or after its references, and failing it if
    /// one of them fails (concern 96: a chain of substitutions becomes one
    /// commit). The default is `false`: [`commit`](Self::commit) after the
    /// references are valid.
    fn submits_early(&self) -> bool {
        false
    }

    /// [`commit`](Self::commit) in two halves: queue the commit and return
    /// at once, then [`CommitWait::wait`] for it. The same checks apply.
    /// The default commits now.
    fn submit(self: Box<Self>, verified: &VerifiedTree) -> Result<Box<dyn CommitWait>, SinkError> {
        self.commit(verified)?;
        Ok(Box::new(Committed))
    }
}

/// A commit queued by [`TreeAdopt::submit`].
pub trait CommitWait: Send {
    /// Waits for the commit; its result is [`TreeAdopt::commit`]'s.
    fn wait(self: Box<Self>) -> Result<(), SinkError>;
}

/// The [`CommitWait`] of a commit already done.
struct Committed;

impl CommitWait for Committed {
    fn wait(self: Box<Self>) -> Result<(), SinkError> {
        Ok(())
    }
}
