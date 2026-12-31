//! ekabuild's private CAS operations between ekabuildd peers
//! (`docs/m5-design.md` §2.4): the bodies of the `ekabuild-cas-1` opcodes.
//!
//! Negotiated as the worker feature
//! [`FEATURE_EKABUILD_CAS`](crate::version::FEATURE_EKABUILD_CAS) (1.38
//! feature sets; a stock daemon never advertises it, a C++ client never
//! offers it). Each operation sends no arguments after its opcode; its
//! request body follows as a **framed stream** (as `AddMultipleToStore`'s
//! payload), and its response body is a framed stream after `STDERR_LAST`.
//! Errors are ordinary recoverable `STDERR_ERROR`s. Only trusted clients may
//! use them.
//!
//! Bodies use a private, versioned-by-feature encoding: `u64` little-endian
//! integers, byte strings as a `u64` length then the bytes (no padding),
//! store paths as their base names, and object keys as 33 bytes (the
//! object kind, then its BLAKE3 digest; `ekacas::pack::ObjectKind`, the
//! same keys as M4's `cas/v1/push/missing`).
//!
//! | Op | Request | Response |
//! |---|---|---|
//! | [`CasMissing`](Op::CasMissing) | keys | the keys the store lacks (committed or pending objects count as present) |
//! | [`CasPushPack`](Op::CasPushPack) | a published pack (`ekacas::pack`, the M4 wire pack) | `u64` records newly stored |
//! | [`CasAdoptPaths`](Op::CasAdoptPaths) | `ekm.v1` manifests, references first | per path: name, error or none |
//! | [`CasManifests`](Op::CasManifests) | paths | per valid path: name, `ekm.v1` manifest (with `CASSig`s and signatures), its object keys |
//! | [`CasFetch`](Op::CasFetch) | keys | a published pack of those objects |
//! | [`InventorySince`](Op::InventorySince) | epoch, seq | epoch, seq, full flag, added paths, removed paths |
//! | [`CasPushStream`](Op::CasPushStream) | a record stream ([`StreamItem`]) | [`PushSummary`] |
//! | [`CasFetchStream`](Op::CasFetchStream) | keys | a record stream, one entry per key, **streamed** |
//! | [`CasDeltas`](Op::CasDeltas) | [`DeltaWant`]s: (base, target, budget) | per want: a `delta.v1` record or none |
//! | [`CasSync`](Op::CasSync) | [`SyncRequest`]: wanted paths, have hints | a sync stream ([`SyncItem`]), **streamed** |
//! | [`CasStage`](Op::CasStage) | a sync stream (manifests, objects, path ends) | per path a [`StageResult`] |
//!
//! # Streamed transfers (`docs/m6-design.md` §6, M6 WP3)
//!
//! Negotiated separately, as
//! [`FEATURE_EKABUILD_CAS_STREAM`](crate::version::FEATURE_EKABUILD_CAS_STREAM),
//! so a peer without it keeps using `CasPushPack`/`CasFetch`.
//!
//! - A **record stream** is the content of a framed stream: entries back to
//!   back, each a `u64` tag, then a record (`1`: `u64` length, then one
//!   whole `EKOB` record, `FORMATS.md` §2.2) or an absent object (`2`: its
//!   33-byte key). The framing's terminator ends it.
//! - `CasPushStream`'s request body is a record stream (records only).
//!   The receiver ([`receive_push`]) verifies every record as it arrives
//!   (BLAKE3 of the content, the store's ingest checks), stores it pending,
//!   and **commits every [`WINDOW_BYTES`] or [`WINDOW_TIME`]** with the
//!   store's durable ordering (pack fdatasync, then the index rows in a
//!   `synchronous=FULL` commit; concern 167 (a)). Records
//!   that fail verification are counted and skipped, so the stream stays
//!   in step. Whatever arrived whole is committed even when the stream
//!   breaks.
//! - `CasFetchStream`'s response is a record stream sent **after
//!   `STDERR_LAST`** as the records are read, one entry per requested key
//!   in request order (as `NarFromPath`'s NAR: an error after it closes
//!   the connection). The receiver checks each record against the key it
//!   asked for, verifies it, and commits its own windows.
//! - **Resume = re-run `CasMissing`** (§6.2): objects are content-addressed
//!   and idempotent, so after a lost connection the sender asks again what
//!   is missing and sends only that. At most one uncommitted window is lost
//!   per cut; no offsets, tokens or transfer state are kept. The drivers
//!   are [`crate::client::cas::push_resumable`] and
//!   [`crate::client::cas::fetch_resumable`].
//!
//! # Commit acknowledgements (`ekabuild-cas-stream-ack-1`, concern 167 (b))
//!
//! Negotiated as
//! [`FEATURE_EKABUILD_CAS_STREAM_ACK`](crate::version::FEATURE_EKABUILD_CAS_STREAM_ACK)
//! on top of the stream feature. Nothing in any body changes: after each
//! window of a `CasPushStream` is committed durably, the receiver sends a
//! `STDERR_RESULT` (activity `0`, type [`RESULT_CAS_COMMIT`], two `Int`
//! fields: [`CommitAck`]) while the request body is still arriving, as
//! upstream daemons log while reading `AddMultipleToStore`'s framed
//! stream. `records` counts the stream's records, from its start, that
//! the commit covers (every record received whole, in stream order);
//! `rejected` how many of those failed verification. The sender
//! ([`crate::client::cas::push_resumable`]) then drops acknowledged keys
//! for good: after a cut it neither asks `CasMissing` about them nor sends
//! them again. A window with rejected records is not dropped (the sender
//! cannot tell which records they were); its keys go back through
//! `CasMissing`, which finds the rejected ones. Acks are never sent
//! without the feature, so an older sender sees no new message, and a
//! sender facing an older receiver resumes by `CasMissing` alone.
//!
//! `CasFetchStream` needs no acks: its receiver is the asking side, which
//! commits its own windows durably ([`crate::client::cas::PackSink`]) and
//! resumes from them; the sender keeps no state. `CasStage` commits its
//! windows durably too but answers only per path, at its end.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ekabuild_core::StorePath;
use ekacas::pack::{self as epack, ObjectKind};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{Result, WireError};
use crate::worker::Op;

/// An object key: the object kind (`1` chunk, `2` directory, `3` blob
/// index), then its 32-byte BLAKE3 digest.
pub type ObjectKey = [u8; 33];

/// Largest request body a server reads into memory (a pushed pack is at
/// most this; the client splits larger transfers).
pub const MAX_REQUEST: u64 = 256 << 20;
/// Largest response body a client reads into memory.
pub const MAX_RESPONSE: u64 = 1 << 30;
/// Target size of one pushed or fetched pack.
pub const PACK_TARGET: u64 = 64 << 20;

/// The private operations, in opcode order.
pub const OPS: [Op; 11] = [
    Op::CasMissing,
    Op::CasPushPack,
    Op::CasAdoptPaths,
    Op::CasManifests,
    Op::CasFetch,
    Op::InventorySince,
    Op::CasPushStream,
    Op::CasFetchStream,
    Op::CasDeltas,
    Op::CasSync,
    Op::CasStage,
];

/// Whether `op`'s response is a record stream sent after `STDERR_LAST`
/// while it is produced ([`StreamWriter`]), rather than a buffered body.
pub fn streams_response(op: Op) -> bool {
    matches!(op, Op::CasFetchStream | Op::InventoryWatch | Op::CasSync)
}

/// Builds a body.
#[derive(Debug, Default, Clone)]
pub struct Writer(Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn u64(&mut self, n: u64) -> &mut Self {
        self.0.extend_from_slice(&n.to_le_bytes());
        self
    }

    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.u64(b.len() as u64);
        self.0.extend_from_slice(b);
        self
    }

    /// `b` as is (no length).
    pub fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }

    pub fn path(&mut self, p: &StorePath) -> &mut Self {
        self.bytes(p.base_name().as_bytes())
    }

    pub fn paths<'a>(&mut self, ps: impl ExactSizeIterator<Item = &'a StorePath>) -> &mut Self {
        self.u64(ps.len() as u64);
        for p in ps {
            self.path(p);
        }
        self
    }

    pub fn keys(&mut self, keys: &[ObjectKey]) -> &mut Self {
        self.u64(keys.len() as u64);
        for k in keys {
            self.0.extend_from_slice(k);
        }
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Reads a body; every count is checked against what is left before it
/// drives an allocation.
#[derive(Debug, Clone)]
pub struct Reader<'a>(&'a [u8]);

fn bad(what: &str) -> WireError {
    WireError::NotSupported(format!("malformed ekabuild CAS body: {what}"))
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self(b)
    }

    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(bad(what));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    pub fn u64(&mut self) -> Result<u64> {
        let b = self.take(8, "truncated integer")?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    /// A count of items of at least `min` bytes each.
    fn count(&mut self, min: usize) -> Result<usize> {
        let n = self.u64()?;
        if n > (self.0.len() / min.max(1)) as u64 {
            return Err(bad("count larger than the body"));
        }
        Ok(n as usize)
    }

    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u64()?;
        let n = usize::try_from(n).map_err(|_| bad("length"))?;
        self.take(n, "truncated bytes")
    }

    /// Exactly `n` bytes (no length).
    pub fn bytes_exact(&mut self, n: usize) -> Result<&'a [u8]> {
        self.take(n, "truncated bytes")
    }

    pub fn path(&mut self) -> Result<StorePath> {
        let b = self.bytes()?;
        let s = std::str::from_utf8(b).map_err(|_| bad("store path"))?;
        Ok(StorePath::from_base_name(s)?)
    }

    pub fn paths(&mut self) -> Result<Vec<StorePath>> {
        let n = self.count(8)?;
        (0..n).map(|_| self.path()).collect()
    }

    pub fn keys(&mut self) -> Result<Vec<ObjectKey>> {
        let n = self.count(33)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let mut k = [0u8; 33];
            k.copy_from_slice(self.take(33, "truncated key")?);
            out.push(k);
        }
        Ok(out)
    }

    /// The rest of the body.
    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }

    /// Fails unless the body was read to its end.
    pub fn end(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes(self.0.len()))
        }
    }
}

/// Most pairs in one `CasDeltas` request.
pub const MAX_DELTA_PAIRS: usize = 4096;

/// Largest `CasDeltas` response: once its records reach this, the holder
/// answers "none" for the remaining pairs (the asker fetches their chunks
/// or asks again). At least one largest delta record fits.
pub const MAX_DELTA_RESPONSE: u64 = 2 * ekacas::delta::MAX_DELTA_RECORD_LEN;

/// One pair of a `CasDeltas` request (`docs/m6-design.md` §7, M6c): the
/// asker holds `base` and lacks chunks of `target`. The holder answers
/// with a `delta.v1` record from `base` to `target` (`FORMATS.md` §7) of
/// at most `budget` bytes (what the asker would otherwise fetch), or
/// "none". The asker verifies everything ([`ekacas::delta::parse_record`],
/// [`ekacas::Delta::apply`]) and falls back to chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeltaWant {
    /// The base blob's digest (BLAKE3 of its content).
    pub base: [u8; 32],
    /// The target blob's digest.
    pub target: [u8; 32],
    /// Largest record worth sending.
    pub budget: u64,
}

/// `CasDeltas` request.
pub fn encode_delta_wants(wants: &[DeltaWant]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u64(wants.len() as u64);
    for d in wants {
        w.0.extend_from_slice(&d.base);
        w.0.extend_from_slice(&d.target);
        w.u64(d.budget);
    }
    w.finish()
}

/// `CasDeltas` request: at most [`MAX_DELTA_PAIRS`] pairs.
pub fn decode_delta_wants(b: &[u8]) -> Result<Vec<DeltaWant>> {
    let mut r = Reader::new(b);
    let n = r.count(72)?;
    if n > MAX_DELTA_PAIRS {
        return Err(bad("too many delta pairs"));
    }
    let mut out = Vec::with_capacity(n);
    let digest = |r: &mut Reader<'_>| -> Result<[u8; 32]> {
        let mut d = [0u8; 32];
        d.copy_from_slice(r.take(32, "truncated digest")?);
        Ok(d)
    };
    for _ in 0..n {
        let base = digest(&mut r)?;
        let target = digest(&mut r)?;
        let budget = r.u64()?;
        out.push(DeltaWant {
            base,
            target,
            budget,
        });
    }
    r.end()?;
    Ok(out)
}

/// `CasDeltas` response: per want, in order, `0` (none) or `1` and the
/// delta record.
pub fn encode_delta_answers(answers: &[Option<Vec<u8>>]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u64(answers.len() as u64);
    for a in answers {
        match a {
            None => w.u64(0),
            Some(rec) => w.u64(1).bytes(rec),
        };
    }
    w.finish()
}

/// `CasDeltas` response to a request of `n` wants (the records are only
/// framed here; the asker verifies them).
pub fn decode_delta_answers(b: &[u8], n: usize) -> Result<Vec<Option<&[u8]>>> {
    let mut r = Reader::new(b);
    if r.count(8)? != n {
        return Err(bad("delta answers do not match the request"));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(match r.u64()? {
            0 => None,
            1 => Some(r.bytes()?),
            _ => return Err(bad("delta answer tag")),
        });
    }
    r.end()?;
    Ok(out)
}

/// One path of a `CasManifests` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathManifestBody {
    pub path: StorePath,
    /// The encoded `ekm.v1` manifest (empty layout).
    pub manifest: Vec<u8>,
    /// Every object of its tree (directories, blob indexes, chunks),
    /// sorted and unique.
    pub keys: Vec<ObjectKey>,
}

/// `CasManifests` response.
pub fn encode_manifests(ms: &[PathManifestBody]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u64(ms.len() as u64);
    for m in ms {
        w.path(&m.path).bytes(&m.manifest).keys(&m.keys);
    }
    w.finish()
}

/// `CasManifests` response.
pub fn decode_manifests(b: &[u8]) -> Result<Vec<PathManifestBody>> {
    let mut r = Reader::new(b);
    let n = r.count(24)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(PathManifestBody {
            path: r.path()?,
            manifest: r.bytes()?.to_vec(),
            keys: r.keys()?,
        });
    }
    r.end()?;
    Ok(out)
}

/// `CasAdoptPaths` request: encoded manifests, references first.
pub fn encode_adopt(manifests: &[Vec<u8>]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u64(manifests.len() as u64);
    for m in manifests {
        w.bytes(m);
    }
    w.finish()
}

/// `CasAdoptPaths` request.
pub fn decode_adopt(b: &[u8]) -> Result<Vec<&[u8]>> {
    let mut r = Reader::new(b);
    let n = r.count(8)?;
    let out = (0..n).map(|_| r.bytes()).collect::<Result<Vec<_>>>()?;
    r.end()?;
    Ok(out)
}

/// `CasAdoptPaths` response: per path, `None` if it is valid now.
pub fn encode_adopted(rs: &[(StorePath, Option<String>)]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u64(rs.len() as u64);
    for (p, e) in rs {
        w.path(p);
        match e {
            None => w.u64(0),
            Some(e) => w.u64(1).bytes(e.as_bytes()),
        };
    }
    w.finish()
}

/// `CasAdoptPaths` response.
pub fn decode_adopted(b: &[u8]) -> Result<Vec<(StorePath, Option<String>)>> {
    let mut r = Reader::new(b);
    let n = r.count(16)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let p = r.path()?;
        let e = match r.u64()? {
            0 => None,
            1 => Some(String::from_utf8_lossy(r.bytes()?).into_owned()),
            _ => return Err(bad("adopt result tag")),
        };
        out.push((p, e));
    }
    r.end()?;
    Ok(out)
}

/// `InventorySince` response: what changed among the remote's valid paths
/// since `(epoch, seq)`, or, when the remote cannot say (another epoch, or
/// the journal no longer reaches back that far), every valid path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InventoryDelta {
    /// The remote journal's epoch (random; a new one means the journal
    /// was reset).
    pub epoch: u64,
    /// The last journal entry this answer includes: ask from here next.
    pub seq: u64,
    /// `added` is the whole set of valid paths, and `removed` empty.
    pub full: bool,
    pub added: Vec<StorePath>,
    pub removed: Vec<StorePath>,
    /// With `ekabuild-cas-sync-1`, when asked: the [`root_id`] of each path
    /// of `added`, in the same order (all zero for a path without content
    /// in the CAS). Empty otherwise.
    pub roots: Vec<[u8; 32]>,
}

impl InventoryDelta {
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(false)
    }

    /// The answer, with the roots section when `roots` was asked
    /// (`ekabuild-cas-sync-1`): a count equal to `added`'s, then 32 bytes
    /// per path.
    pub fn encode_with(&self, roots: bool) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.epoch)
            .u64(self.seq)
            .u64(u64::from(self.full))
            .paths(self.added.iter())
            .paths(self.removed.iter());
        if roots {
            write_roots(&mut w, &self.added, &self.roots);
        }
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        Self::decode_with(b, false)
    }

    /// Decodes an answer that has the roots section (`roots`) or not.
    pub fn decode_with(b: &[u8], roots: bool) -> Result<Self> {
        let mut r = Reader::new(b);
        let mut d = Self {
            epoch: r.u64()?,
            seq: r.u64()?,
            full: r.u64()? != 0,
            added: r.paths()?,
            removed: r.paths()?,
            roots: Vec::new(),
        };
        if roots {
            d.roots = read_roots(&mut r, d.added.len())?;
        }
        r.end()?;
        Ok(d)
    }
}

/// The roots section of an inventory answer: one root id per added path.
pub(crate) fn write_roots(w: &mut Writer, added: &[StorePath], roots: &[[u8; 32]]) {
    w.u64(added.len() as u64);
    for i in 0..added.len() {
        w.raw(roots.get(i).unwrap_or(&[0; 32]));
    }
}

/// Reads a roots section for `n` added paths.
pub(crate) fn read_roots(r: &mut Reader<'_>, n: usize) -> Result<Vec<[u8; 32]>> {
    if r.count(32)? != n {
        return Err(bad("the roots do not match the added paths"));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let mut d = [0u8; 32];
        d.copy_from_slice(r.take(32, "truncated root")?);
        out.push(d);
    }
    Ok(out)
}

/// `InventorySince` request: `(epoch, seq)`, and with
/// `ekabuild-cas-sync-1` a third `u64`, `1`, asking for the roots
/// section ([`InventoryDelta::encode_with`]).
pub fn encode_inventory_since(epoch: u64, seq: u64, roots: bool) -> Vec<u8> {
    let mut w = Writer::new();
    w.u64(epoch).u64(seq);
    if roots {
        w.u64(1);
    }
    w.finish()
}

/// `InventorySince` request: `(epoch, seq, roots)`.
pub fn decode_inventory_since(b: &[u8]) -> Result<(u64, u64, bool)> {
    let mut r = Reader::new(b);
    let epoch = r.u64()?;
    let seq = r.u64()?;
    let roots = if r.0.is_empty() {
        false
    } else {
        match r.u64()? {
            1 => true,
            _ => return Err(bad("roots flag")),
        }
    };
    r.end()?;
    Ok((epoch, seq, roots))
}

// ---------------------------------------------------------------------
// Streamed transfers (`docs/m6-design.md` §6)

/// A boxed `Send` future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A receiver commits (pack sync, then index rows) once this many record
/// bytes are uncommitted (§6.2): what a cut connection loses at most.
pub const WINDOW_BYTES: u64 = 64 << 20;
/// … or once its oldest uncommitted record is this old.
pub const WINDOW_TIME: Duration = Duration::from_secs(2);
/// Record bytes a receiver verifies and stores at once (bounds its
/// memory, with one record).
pub const BATCH_BYTES: u64 = 4 << 20;
/// Largest record in a stream. Chunks are at most 64 KiB; a blob index of
/// a 4 GiB file is about 10 MB; a `delta.v1` at most 64 MiB.
pub const MAX_RECORD: u64 = 128 << 20;
/// Keys per `CasFetchStream` request (2 MiB of keys).
pub const STREAM_KEYS: usize = 1 << 16;
/// Frame size of a streamed response.
const STREAM_FRAME: usize = 1 << 20;

const TAG_RECORD: u64 = 1;
const TAG_ABSENT: u64 = 2;

/// One entry of a record stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamItem {
    /// One whole `EKOB` record, verbatim.
    Record(Vec<u8>),
    /// The sender does not have (or cannot read) this object.
    Absent(ObjectKey),
}

/// Appends a record entry to `out`.
pub fn encode_record_entry(out: &mut Vec<u8>, record: &[u8]) {
    out.extend_from_slice(&TAG_RECORD.to_le_bytes());
    out.extend_from_slice(&(record.len() as u64).to_le_bytes());
    out.extend_from_slice(record);
}

/// Appends an absent-object entry to `out`.
pub fn encode_absent_entry(out: &mut Vec<u8>, key: &ObjectKey) {
    out.extend_from_slice(&TAG_ABSENT.to_le_bytes());
    out.extend_from_slice(key);
}

/// Reads one entry of a record stream; `None` at its end (the reader
/// reports end of file exactly between entries).
pub async fn read_item<R: AsyncRead + Unpin + ?Sized>(r: &mut R) -> Result<Option<StreamItem>> {
    let mut tag = [0u8; 8];
    let mut n = 0;
    while n < tag.len() {
        let k = r.read(&mut tag[n..]).await?;
        if k == 0 {
            return if n == 0 {
                Ok(None)
            } else {
                Err(WireError::Truncated)
            };
        }
        n += k;
    }
    match u64::from_le_bytes(tag) {
        TAG_RECORD => {
            let mut len = [0u8; 8];
            r.read_exact(&mut len).await?;
            let len = u64::from_le_bytes(len);
            if len == 0 || len > MAX_RECORD {
                return Err(bad("record length"));
            }
            // Grown as the data arrives, not allocated from the length.
            let mut rec = Vec::new();
            let got = (&mut *r).take(len).read_to_end(&mut rec).await?;
            if got as u64 != len {
                return Err(WireError::Truncated);
            }
            Ok(Some(StreamItem::Record(rec)))
        }
        TAG_ABSENT => {
            let mut k = [0u8; 33];
            r.read_exact(&mut k).await?;
            Ok(Some(StreamItem::Absent(k)))
        }
        t => Err(WireError::InvalidTag {
            what: "record stream entry",
            value: t,
        }),
    }
}

/// The key a record says it holds (its header only; nothing verified).
pub fn record_key(record: &[u8]) -> Option<ObjectKey> {
    let h = epack::parse_header(record).ok()?;
    let mut k = [0u8; 33];
    k[0] = h.kind as u8;
    k[1..].copy_from_slice(h.digest.as_bytes());
    Some(k)
}

/// Verifies one received record (`FORMATS.md` §2.2): exactly one record,
/// the object `expected`, whose content hashes to its key (or check
/// field), with a canonical codec, and that decodes as its kind
/// (`blob.v1`, `directory.v1`). The receiving store verifies again when it
/// ingests; this check lets a receiver drop a bad record and keep the
/// rest of its window.
pub fn verify_record(record: &[u8], expected: &ObjectKey) -> std::result::Result<(), String> {
    // The header first: an unasked-for object, or a `raw_len` over its
    // kind's cap, is refused before anything is decompressed (concern 281).
    let h = epack::parse_header(record).map_err(|e| e.to_string())?;
    if h.kind as u8 != expected[0] || h.digest.as_bytes()[..] != expected[1..] {
        return Err("not the object asked for".into());
    }
    if h.record_len() < record.len() as u64 {
        return Err("trailing bytes after the record".into());
    }
    let (h, _, raw) = epack::parse_record_raw(record).map_err(|e| e.to_string())?;
    if h.kind == ObjectKind::Directory {
        ekacas::Directory::decode(&raw).map_err(|e| format!("bad directory: {e}"))?;
    }
    Ok(())
}

/// The records of a published pack, verbatim, split by their headers
/// (nothing verified: for a sender re-framing its own store's records).
pub fn split_records(pack: &[u8]) -> std::result::Result<Vec<&[u8]>, String> {
    match epack::parse_pack_header(pack) {
        Some(epack::PUBLISHED_PACK_ID) => {}
        _ => return Err("not a published pack".into()),
    }
    let mut out = Vec::new();
    let mut pos = epack::PACK_HEADER_LEN as usize;
    while pos < pack.len() {
        let h = epack::parse_header(&pack[pos..]).map_err(|e| e.to_string())?;
        let end = usize::try_from(h.record_len())
            .ok()
            .and_then(|n| pos.checked_add(n))
            .filter(|e| *e <= pack.len())
            .ok_or("truncated record")?;
        out.push(&pack[pos..end]);
        pos = end;
    }
    Ok(out)
}

/// `CasPushStream` response: what the receiver did with the stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PushSummary {
    /// Records received whole.
    pub received: u64,
    /// Of those, records not stored before.
    pub stored: u64,
    /// Records that failed verification (not stored; send them again).
    pub rejected: u64,
    /// Commits made (windows).
    pub commits: u64,
}

impl PushSummary {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.received)
            .u64(self.stored)
            .u64(self.rejected)
            .u64(self.commits);
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let s = Self {
            received: r.u64()?,
            stored: r.u64()?,
            rejected: r.u64()?,
            commits: r.u64()?,
        };
        r.end()?;
        Ok(s)
    }
}

/// When a receiver commits: after [`WINDOW_BYTES`] or [`WINDOW_TIME`] of
/// uncommitted records.
#[derive(Debug, Clone)]
pub struct CommitWindow {
    max_bytes: u64,
    max_time: Duration,
    bytes: u64,
    since: Option<Instant>,
}

impl Default for CommitWindow {
    fn default() -> Self {
        Self::new(WINDOW_BYTES, WINDOW_TIME)
    }
}

impl CommitWindow {
    pub fn new(max_bytes: u64, max_time: Duration) -> Self {
        Self {
            max_bytes,
            max_time,
            bytes: 0,
            since: None,
        }
    }

    /// `n` more uncommitted bytes.
    pub fn add(&mut self, n: u64) {
        self.bytes += n;
        self.since.get_or_insert_with(Instant::now);
    }

    /// Uncommitted bytes.
    pub fn pending(&self) -> u64 {
        self.bytes
    }

    /// Whether it is time to commit.
    pub fn due(&self) -> bool {
        self.bytes >= self.max_bytes
            || (self.bytes > 0 && self.since.is_some_and(|t| t.elapsed() >= self.max_time))
    }

    /// Everything was committed.
    pub fn reset(&mut self) {
        self.bytes = 0;
        self.since = None;
    }
}

/// `STDERR_RESULT` type of a durable commit acknowledgement in a
/// `CasPushStream` ([`CommitAck`]; `ekabuild-cas-stream-ack-1`). Upstream
/// result types are `100`–`113`; this one is in ekabuild's private
/// opcode range and only sent to a client that negotiated the feature.
pub const RESULT_CAS_COMMIT: u64 = 0x6b06;

/// A durable commit acknowledgement: the first `records` records of the
/// stream are committed durably, except `rejected` of them that failed
/// verification (cumulative counts, from the start of the stream).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommitAck {
    pub records: u64,
    pub rejected: u64,
}

impl CommitAck {
    /// Sends it on `logger` (a daemon's session).
    pub async fn send(&self, logger: &crate::daemon::Logger) {
        use crate::daemon::{Field, ResultType};
        let fields = vec![Field::Int(self.records), Field::Int(self.rejected)];
        logger
            .result(0, ResultType(RESULT_CAS_COMMIT), fields)
            .await;
    }

    /// The `STDERR_RESULT` that carries it.
    pub fn to_stderr(&self) -> crate::daemon::StderrMessage {
        use crate::daemon::{Field, ResultType, StderrMessage};
        StderrMessage::Result {
            id: 0,
            ty: ResultType(RESULT_CAS_COMMIT),
            fields: vec![Field::Int(self.records), Field::Int(self.rejected)],
        }
    }

    /// The acknowledgement `msg` carries, if it is one.
    pub fn from_stderr(msg: &crate::daemon::StderrMessage) -> Option<Self> {
        use crate::daemon::{Field, StderrMessage};
        match msg {
            StderrMessage::Result { id: 0, ty, fields } if ty.0 == RESULT_CAS_COMMIT => {
                match fields.as_slice() {
                    [Field::Int(records), Field::Int(rejected)] if rejected <= records => {
                        Some(Self {
                            records: *records,
                            rejected: *rejected,
                        })
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// What one [`PushSink::ingest`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IngestCounts {
    /// Records not stored before.
    pub stored: u64,
    /// Records that failed verification (skipped).
    pub rejected: u64,
}

/// The store side of [`receive_push`].
pub trait PushSink: Send {
    /// Verify and store `records` (pending), skipping those that fail
    /// verification. An `Err` is a store failure and ends the stream.
    fn ingest(
        &mut self,
        records: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, std::result::Result<IngestCounts, String>>;

    /// Make everything ingested so far durable: pack sync, then index
    /// rows in a durable commit (concern 167 (a)).
    fn commit(&mut self) -> BoxFuture<'_, std::result::Result<(), String>>;

    /// Called after each successful [`commit`](Self::commit) with what is
    /// now durable: a receiver that negotiated
    /// `ekabuild-cas-stream-ack-1` sends it to the sender
    /// ([`CommitAck::to_stderr`]). The default does nothing.
    fn committed(&mut self, ack: CommitAck) -> BoxFuture<'_, ()> {
        let _ = ack;
        Box::pin(async {})
    }
}

/// Receive a `CasPushStream` body from `r` into `sink`: verify and store
/// records in batches of [`BATCH_BYTES`], commit every `window`. What
/// arrived whole is stored and committed even if the stream fails.
pub async fn receive_push<R, S>(
    r: &mut R,
    sink: &mut S,
    mut window: CommitWindow,
) -> std::result::Result<PushSummary, String>
where
    R: AsyncRead + Unpin + Send + ?Sized,
    S: PushSink + ?Sized,
{
    async fn flush<S: PushSink + ?Sized>(
        sink: &mut S,
        batch: &mut Vec<Vec<u8>>,
        batch_bytes: &mut u64,
        sum: &mut PushSummary,
    ) -> std::result::Result<(), String> {
        if batch.is_empty() {
            return Ok(());
        }
        *batch_bytes = 0;
        let c = sink.ingest(std::mem::take(batch)).await?;
        sum.stored += c.stored;
        sum.rejected += c.rejected;
        Ok(())
    }
    async fn commit<S: PushSink + ?Sized>(
        sink: &mut S,
        window: &mut CommitWindow,
        sum: &mut PushSummary,
    ) -> std::result::Result<(), String> {
        if window.pending() == 0 {
            return Ok(());
        }
        sink.commit().await?;
        window.reset();
        sum.commits += 1;
        // Every record received so far was flushed before this commit.
        sink.committed(CommitAck {
            records: sum.received,
            rejected: sum.rejected,
        })
        .await;
        Ok(())
    }

    let mut sum = PushSummary::default();
    let mut batch = Vec::new();
    let mut batch_bytes = 0u64;
    let end = loop {
        match read_item(r).await {
            Ok(Some(StreamItem::Record(rec))) => {
                sum.received += 1;
                let n = rec.len() as u64;
                batch.push(rec);
                batch_bytes += n;
                window.add(n);
                let due = window.due();
                if (batch_bytes >= BATCH_BYTES || due)
                    && let Err(e) = flush(sink, &mut batch, &mut batch_bytes, &mut sum).await
                {
                    break Err(e);
                }
                if due && let Err(e) = commit(sink, &mut window, &mut sum).await {
                    break Err(e);
                }
            }
            Ok(Some(StreamItem::Absent(_))) => {
                break Err("malformed pushed stream: an absent-object entry".into());
            }
            Ok(None) => break Ok(()),
            Err(e) => break Err(format!("reading the pushed stream: {e}")),
        }
    };
    // Whole records that arrived are kept, even after a failure: a retry
    // sends only what is still missing (§6.2).
    let tail = async {
        flush(sink, &mut batch, &mut batch_bytes, &mut sum).await?;
        commit(sink, &mut window, &mut sum).await
    }
    .await;
    match (end, tail) {
        (Ok(()), Ok(())) => Ok(sum),
        (Err(e), _) | (Ok(()), Err(e)) => Err(e),
    }
}

/// Writes a record stream as a framed stream (the response of
/// `CasFetchStream`), in frames of at most 1 MiB.
#[derive(Debug)]
pub struct StreamWriter<W> {
    w: W,
    buf: Vec<u8>,
    written: u64,
}

impl<W: AsyncWrite + Unpin> StreamWriter<W> {
    pub fn new(w: W) -> Self {
        Self {
            w,
            buf: Vec::with_capacity(STREAM_FRAME),
            written: 0,
        }
    }

    async fn emit(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            self.w
                .write_all(&(self.buf.len() as u64).to_le_bytes())
                .await?;
            self.w.write_all(&self.buf).await?;
            self.written += self.buf.len() as u64;
            self.buf.clear();
        }
        Ok(())
    }

    async fn push(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let n = data.len().min(STREAM_FRAME - self.buf.len());
            self.buf.extend_from_slice(&data[..n]);
            data = &data[n..];
            if self.buf.len() == STREAM_FRAME {
                self.emit().await?;
            }
        }
        Ok(())
    }

    /// One record entry.
    pub async fn record(&mut self, record: &[u8]) -> io::Result<()> {
        let mut head = Vec::with_capacity(16);
        head.extend_from_slice(&TAG_RECORD.to_le_bytes());
        head.extend_from_slice(&(record.len() as u64).to_le_bytes());
        self.push(&head).await?;
        self.push(record).await
    }

    /// One sync stream entry ([`SyncItem`]).
    pub async fn item(&mut self, item: &SyncItem) -> io::Result<()> {
        match item {
            SyncItem::Record(r) => self.record(r).await,
            other => {
                let mut e = Vec::new();
                encode_sync_item(&mut e, other);
                self.push(&e).await
            }
        }
    }

    /// One absent-object entry.
    pub async fn absent(&mut self, key: &ObjectKey) -> io::Result<()> {
        let mut e = Vec::with_capacity(41);
        encode_absent_entry(&mut e, key);
        self.push(&e).await
    }

    /// Sends what is buffered now (a frame boundary).
    pub async fn flush(&mut self) -> io::Result<()> {
        self.emit().await?;
        self.w.flush().await
    }

    /// The last frame and the terminator.
    pub async fn finish(&mut self) -> io::Result<()> {
        self.emit().await?;
        self.w.write_all(&0u64.to_le_bytes()).await?;
        self.w.flush().await
    }

    /// Entry bytes written so far (frame headers excluded).
    pub fn written(&self) -> u64 {
        self.written
    }
}

/// Produces a request body while it is sent
/// ([`crate::client::WorkerClient::private_call_streamed`]).
pub trait BodySource {
    /// The next piece of the body, or `None` at its end.
    fn next_chunk(&mut self) -> BoxFuture<'_, io::Result<Option<Vec<u8>>>>;
}

/// The store side of [`serve_fetch`].
pub trait FetchSource: Send {
    /// The records of `keys[start..]`, in order, for a prefix of about
    /// `max_bytes` (at least one key): `None` for an object the store does
    /// not have or cannot read.
    fn read(
        &mut self,
        keys: Arc<[ObjectKey]>,
        start: usize,
        max_bytes: u64,
    ) -> BoxFuture<'_, std::result::Result<Vec<Option<Vec<u8>>>, String>>;
}

/// Send the `CasFetchStream` response for `keys` from `src` to `out`:
/// one entry per key, in order, read [`BATCH_BYTES`] at a time. The
/// terminator is the caller's ([`StreamWriter::finish`]).
pub async fn serve_fetch<W, S>(
    keys: Vec<ObjectKey>,
    out: &mut StreamWriter<W>,
    src: &mut S,
) -> std::result::Result<(), String>
where
    W: AsyncWrite + Unpin + Send,
    S: FetchSource + ?Sized,
{
    let keys: Arc<[ObjectKey]> = keys.into();
    let mut i = 0;
    while i < keys.len() {
        let recs = src.read(Arc::clone(&keys), i, BATCH_BYTES).await?;
        if recs.is_empty() || i + recs.len() > keys.len() {
            return Err("internal error: the object source read nothing".into());
        }
        for r in recs {
            let res = match r {
                Some(rec) => out.record(&rec).await,
                None => out.absent(&keys[i]).await,
            };
            res.map_err(|e| format!("sending objects: {e}"))?;
            i += 1;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Single-round-trip sync (`research/cas/single-round-trip-sync.md`)

/// The identity of a path's content used by have hints and inventories:
/// BLAKE3 of its `CASRoot` text ([`ekacas::fingerprint::cas_root`]). Two
/// copies of a path with the same id have the same tree.
pub fn root_id(node: &ekacas::Node) -> [u8; 32] {
    *ekacas::Digest::of(ekacas::fingerprint::cas_root(node).as_bytes()).as_bytes()
}

/// Have hints: paths with their [`root_id`].
pub type Hints = Vec<(StorePath, [u8; 32])>;

/// Most wanted paths in one `CasSync` request.
pub const MAX_SYNC_WANT: usize = 1 << 16;
/// Most have hints in one `CasSync` request (two base candidates per
/// wanted path, plus the wanted paths themselves).
pub const MAX_SYNC_HINTS: usize = 3 * MAX_SYNC_WANT;

/// `CasSync` request (§3.1): the paths to fetch, references first, and
/// **have hints**: paths the asker holds with their [`root_id`]. The
/// hints decide only what the sender leaves out; the asker diffs what
/// arrives against its own store exactly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncRequest {
    pub want: Vec<StorePath>,
    pub have: Vec<(StorePath, [u8; 32])>,
    /// The asker accepts `delta.v1` records ([`SyncItem::Delta`]).
    pub deltas: bool,
    /// Delta record bytes the asker accepts in all.
    pub budget: u64,
}

impl SyncRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.paths(self.want.iter());
        w.u64(self.have.len() as u64);
        for (p, root) in &self.have {
            w.path(p).raw(root);
        }
        w.u64(u64::from(self.deltas)).u64(self.budget);
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let want = r.paths()?;
        if want.len() > MAX_SYNC_WANT {
            return Err(bad("too many wanted paths"));
        }
        let n = r.count(40)?;
        if n > MAX_SYNC_HINTS {
            return Err(bad("too many have hints"));
        }
        let mut have = Vec::with_capacity(n);
        for _ in 0..n {
            let p = r.path()?;
            let mut root = [0u8; 32];
            root.copy_from_slice(r.take(32, "truncated root")?);
            have.push((p, root));
        }
        let deltas = match r.u64()? {
            0 => false,
            1 => true,
            _ => return Err(bad("deltas flag")),
        };
        let budget = r.u64()?;
        r.end()?;
        Ok(Self {
            want,
            have,
            deltas,
            budget,
        })
    }
}

/// What a `CasSync` sender did ([`SyncItem::Trailer`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncTrailer {
    /// Wanted paths whose manifest was sent.
    pub paths: u64,
    /// Of those, manifests based on a hinted path.
    pub based: u64,
    /// Object records sent, and their bytes.
    pub objects: u64,
    pub object_bytes: u64,
    /// Delta records sent, and their bytes.
    pub deltas: u64,
    pub delta_bytes: u64,
    /// Objects left out only because a hinted base holds them.
    pub skipped: u64,
}

impl SyncTrailer {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.paths)
            .u64(self.based)
            .u64(self.objects)
            .u64(self.object_bytes)
            .u64(self.deltas)
            .u64(self.delta_bytes)
            .u64(self.skipped);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            paths: r.u64()?,
            based: r.u64()?,
            objects: r.u64()?,
            object_bytes: r.u64()?,
            deltas: r.u64()?,
            delta_bytes: r.u64()?,
            skipped: r.u64()?,
        })
    }
}

/// One entry of a **sync stream**: the response of `CasSync` and the
/// request body of `CasStage`. A record stream's entries (tags `1`, `2`)
/// plus, each as a `u64` tag then a `u64` length and a body:
/// `3` a path's manifest (path, `ekm.v2` bytes), `4` a wanted path the
/// sender does not hold, `5` a `delta.v1` record, `6` the end of a path's
/// objects, `7` the trailer (`CasSync` only, last). A path's entries come
/// in this order: its manifest, its deltas, its objects (each object once
/// in the stream, with the first path that needs it), its end; paths in
/// the request's (reference) order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncItem {
    Record(Vec<u8>),
    Absent(ObjectKey),
    Manifest { path: StorePath, manifest: Vec<u8> },
    Unavailable(StorePath),
    Delta(Vec<u8>),
    PathDone(StorePath),
    Trailer(SyncTrailer),
}

const TAG_MANIFEST: u64 = 3;
const TAG_UNAVAILABLE: u64 = 4;
const TAG_DELTA: u64 = 5;
const TAG_PATH_DONE: u64 = 6;
const TAG_TRAILER: u64 = 7;

/// Appends `item` to `out`.
pub fn encode_sync_item(out: &mut Vec<u8>, item: &SyncItem) {
    let body = |out: &mut Vec<u8>, tag: u64, b: Vec<u8>| {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&(b.len() as u64).to_le_bytes());
        out.extend_from_slice(&b);
    };
    match item {
        SyncItem::Record(r) => encode_record_entry(out, r),
        SyncItem::Absent(k) => encode_absent_entry(out, k),
        SyncItem::Manifest { path, manifest } => {
            let mut w = Writer::new();
            w.path(path).bytes(manifest);
            body(out, TAG_MANIFEST, w.finish());
        }
        SyncItem::Unavailable(p) => {
            let mut w = Writer::new();
            w.path(p);
            body(out, TAG_UNAVAILABLE, w.finish());
        }
        SyncItem::Delta(r) => body(out, TAG_DELTA, r.clone()),
        SyncItem::PathDone(p) => {
            let mut w = Writer::new();
            w.path(p);
            body(out, TAG_PATH_DONE, w.finish());
        }
        SyncItem::Trailer(t) => {
            let mut w = Writer::new();
            t.encode(&mut w);
            body(out, TAG_TRAILER, w.finish());
        }
    }
}

/// Reads one entry of a sync stream; `None` at its end.
pub async fn read_sync_item<R: AsyncRead + Unpin + ?Sized>(r: &mut R) -> Result<Option<SyncItem>> {
    let mut tag = [0u8; 8];
    let mut n = 0;
    while n < tag.len() {
        let k = r.read(&mut tag[n..]).await?;
        if k == 0 {
            return if n == 0 {
                Ok(None)
            } else {
                Err(WireError::Truncated)
            };
        }
        n += k;
    }
    let tag = u64::from_le_bytes(tag);
    if tag == TAG_ABSENT {
        let mut k = [0u8; 33];
        r.read_exact(&mut k).await?;
        return Ok(Some(SyncItem::Absent(k)));
    }
    if !(TAG_RECORD..=TAG_TRAILER).contains(&tag) {
        return Err(WireError::InvalidTag {
            what: "sync stream entry",
            value: tag,
        });
    }
    let mut len = [0u8; 8];
    r.read_exact(&mut len).await?;
    let len = u64::from_le_bytes(len);
    if len == 0 || len > MAX_RECORD {
        return Err(bad("sync entry length"));
    }
    let mut b = Vec::new();
    let got = (&mut *r).take(len).read_to_end(&mut b).await?;
    if got as u64 != len {
        return Err(WireError::Truncated);
    }
    let one_path = |b: &[u8]| -> Result<StorePath> {
        let mut rd = Reader::new(b);
        let p = rd.path()?;
        rd.end()?;
        Ok(p)
    };
    Ok(Some(match tag {
        TAG_RECORD => SyncItem::Record(b),
        TAG_MANIFEST => {
            let mut rd = Reader::new(&b);
            let path = rd.path()?;
            let manifest = rd.bytes()?.to_vec();
            rd.end()?;
            SyncItem::Manifest { path, manifest }
        }
        TAG_UNAVAILABLE => SyncItem::Unavailable(one_path(&b)?),
        TAG_DELTA => SyncItem::Delta(b),
        TAG_PATH_DONE => SyncItem::PathDone(one_path(&b)?),
        _ => {
            let mut rd = Reader::new(&b);
            let t = SyncTrailer::decode(&mut rd)?;
            rd.end()?;
            SyncItem::Trailer(t)
        }
    }))
}

/// What a `CasStage` receiver did with one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageResult {
    /// The path is valid now.
    Adopted,
    /// It was refused (a signature, its content, a reference); the sender
    /// may copy it another way.
    Refused(String),
    /// Its tree is known, but these objects are still missing: push them
    /// and adopt it (`CasPushStream`, `CasAdoptPaths`).
    Missing(Vec<ObjectKey>),
    /// Its manifest could not be resolved here (a hinted base it does not
    /// hold in full): use the complete sequence for it.
    NoTree,
}

/// `CasStage` response: per path, in the order of the stream.
pub fn encode_stage_results(rs: &[(StorePath, StageResult)]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u64(rs.len() as u64);
    for (p, r) in rs {
        w.path(p);
        match r {
            StageResult::Adopted => w.u64(0),
            StageResult::Refused(e) => w.u64(1).bytes(e.as_bytes()),
            StageResult::Missing(keys) => w.u64(2).keys(keys),
            StageResult::NoTree => w.u64(3),
        };
    }
    w.finish()
}

/// `CasStage` response.
pub fn decode_stage_results(b: &[u8]) -> Result<Vec<(StorePath, StageResult)>> {
    let mut r = Reader::new(b);
    let n = r.count(16)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let p = r.path()?;
        let res = match r.u64()? {
            0 => StageResult::Adopted,
            1 => StageResult::Refused(String::from_utf8_lossy(r.bytes()?).into_owned()),
            2 => StageResult::Missing(r.keys()?),
            3 => StageResult::NoTree,
            _ => return Err(bad("stage result tag")),
        };
        out.push((p, res));
    }
    r.end()?;
    Ok(out)
}

/// Checks a request body before `STDERR_LAST` is sent for an op whose
/// response is streamed ([`streams_response`]): afterwards, errors close
/// the connection.
pub fn check_stream_request(op: Op, body: &[u8]) -> Result<()> {
    match op {
        Op::CasFetchStream => {
            let mut r = Reader::new(body);
            r.keys()?;
            r.end()
        }
        Op::InventoryWatch => crate::peer::WatchRequest::decode(body).map(drop),
        Op::CasSync => SyncRequest::decode(body).map(drop),
        _ => Err(bad("not a streamed operation")),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn p(n: &str) -> StorePath {
        StorePath::from_base_name(&format!("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-{n}")).unwrap()
    }

    #[test]
    fn delta_bodies() {
        let wants = vec![
            DeltaWant {
                base: [1; 32],
                target: [2; 32],
                budget: 4096,
            },
            DeltaWant {
                base: [3; 32],
                target: [4; 32],
                budget: 0,
            },
        ];
        let b = encode_delta_wants(&wants);
        assert_eq!(b.len(), 8 + 2 * 72);
        assert_eq!(decode_delta_wants(&b).unwrap(), wants);
        assert!(decode_delta_wants(&b[..b.len() - 1]).is_err());
        let too_many = vec![wants[0]; MAX_DELTA_PAIRS + 1];
        assert!(decode_delta_wants(&encode_delta_wants(&too_many)).is_err());

        let answers = vec![Some(b"EKOB-ish".to_vec()), None];
        let a = encode_delta_answers(&answers);
        let back = decode_delta_answers(&a, 2).unwrap();
        assert_eq!(back, vec![Some(&b"EKOB-ish"[..]), None]);
        // The answers must match the request one to one.
        assert!(decode_delta_answers(&a, 3).is_err());
        let mut bad_tag = a.clone();
        bad_tag[8] = 7;
        assert!(decode_delta_answers(&bad_tag, 2).is_err());
        assert!(OPS.contains(&Op::CasDeltas));
    }

    #[test]
    fn round_trips() {
        let ms = vec![PathManifestBody {
            path: p("a"),
            manifest: b"EKM".to_vec(),
            keys: vec![[1; 33], [2; 33]],
        }];
        assert_eq!(decode_manifests(&encode_manifests(&ms)).unwrap(), ms);
        let ad = vec![(p("a"), None), (p("b"), Some("no".into()))];
        assert_eq!(decode_adopted(&encode_adopted(&ad)).unwrap(), ad);
        let req = encode_adopt(&[b"x".to_vec(), b"yz".to_vec()]);
        assert_eq!(decode_adopt(&req).unwrap(), vec![&b"x"[..], &b"yz"[..]]);
        let d = InventoryDelta {
            epoch: 7,
            seq: 9,
            full: true,
            added: vec![p("a")],
            removed: vec![p("b")],
            roots: Vec::new(),
        };
        assert_eq!(InventoryDelta::decode(&d.encode()).unwrap(), d);
        // With roots (`ekabuild-cas-sync-1`): one per added path.
        let r = InventoryDelta {
            roots: vec![[5; 32]],
            ..d.clone()
        };
        let b = r.encode_with(true);
        assert_eq!(b.len(), d.encode().len() + 8 + 32);
        assert_eq!(InventoryDelta::decode_with(&b, true).unwrap(), r);
        assert!(InventoryDelta::decode(&b).is_err());
        assert!(InventoryDelta::decode_with(&d.encode(), true).is_err());
        // A path without a root is sent as zeros.
        let none = InventoryDelta::decode_with(&d.encode_with(true), true).unwrap();
        assert_eq!(none.roots, vec![[0; 32]]);
        // The request: two numbers, or three with the roots flag.
        assert_eq!(
            decode_inventory_since(&encode_inventory_since(3, 4, false)).unwrap(),
            (3, 4, false)
        );
        assert_eq!(
            decode_inventory_since(&encode_inventory_since(3, 4, true)).unwrap(),
            (3, 4, true)
        );
        let mut bad = encode_inventory_since(3, 4, true);
        bad[16] = 2;
        assert!(decode_inventory_since(&bad).is_err());
    }

    #[test]
    fn sync_request_round_trips() {
        let req = SyncRequest {
            want: vec![p("a"), p("b")],
            have: vec![(p("old"), [7; 32])],
            deltas: true,
            budget: 1 << 20,
        };
        let b = req.encode();
        assert_eq!(SyncRequest::decode(&b).unwrap(), req);
        assert!(check_stream_request(Op::CasSync, &b).is_ok());
        assert!(SyncRequest::decode(&b[..b.len() - 1]).is_err());
        let mut long = b.clone();
        long.push(0);
        assert!(SyncRequest::decode(&long).is_err());
        // The deltas flag is 0 or 1.
        let mut bad = b.clone();
        let at = bad.len() - 16;
        bad[at] = 2;
        assert!(SyncRequest::decode(&bad).is_err());
        let empty = SyncRequest::default();
        assert_eq!(SyncRequest::decode(&empty.encode()).unwrap(), empty);
        assert!(streams_response(Op::CasSync) && !streams_response(Op::CasStage));
        assert!(OPS.contains(&Op::CasSync) && OPS.contains(&Op::CasStage));
    }

    #[tokio::test]
    async fn sync_stream_round_trips() {
        let (k1, r1) = rec(b"one");
        let items = vec![
            SyncItem::Manifest {
                path: p("a"),
                manifest: b"EKM2...".to_vec(),
            },
            SyncItem::Delta(b"EKDL...".to_vec()),
            SyncItem::Record(r1.clone()),
            SyncItem::Absent(k1),
            SyncItem::PathDone(p("a")),
            SyncItem::Unavailable(p("b")),
            SyncItem::Trailer(SyncTrailer {
                paths: 1,
                based: 1,
                objects: 1,
                object_bytes: r1.len() as u64,
                deltas: 1,
                delta_bytes: 7,
                skipped: 12,
            }),
        ];
        let mut out = StreamWriter::new(Vec::new());
        for i in &items {
            out.item(i).await.unwrap();
        }
        out.finish().await.unwrap();
        let framed = out.w;
        let mut src = crate::aio::FramedSource::new(&framed[..], u64::MAX);
        for i in &items {
            assert_eq!(read_sync_item(&mut src).await.unwrap().as_ref(), Some(i));
        }
        assert_eq!(read_sync_item(&mut src).await.unwrap(), None);
        // A record stream is a sync stream; unknown tags and truncation
        // are errors.
        let mut e = Vec::new();
        encode_record_entry(&mut e, &r1);
        assert_eq!(
            read_sync_item(&mut &e[..]).await.unwrap(),
            Some(SyncItem::Record(r1.clone()))
        );
        assert!(read_sync_item(&mut &e[..e.len() - 1]).await.is_err());
        assert!(read_sync_item(&mut &8u64.to_le_bytes()[..]).await.is_err());
        let mut m = Vec::new();
        encode_sync_item(&mut m, &items[0]);
        assert!(read_sync_item(&mut &m[..m.len() - 2]).await.is_err());
        // A manifest entry with trailing bytes in its body.
        let mut body = Writer::new();
        body.path(&p("a")).bytes(b"x").u64(0);
        let body = body.finish();
        let mut bad = Vec::new();
        bad.extend_from_slice(&TAG_MANIFEST.to_le_bytes());
        bad.extend_from_slice(&(body.len() as u64).to_le_bytes());
        bad.extend_from_slice(&body);
        assert!(read_sync_item(&mut &bad[..]).await.is_err());
    }

    #[test]
    fn stage_results_round_trip() {
        let rs = vec![
            (p("a"), StageResult::Adopted),
            (p("b"), StageResult::Refused("no signature".into())),
            (p("c"), StageResult::Missing(vec![[1; 33], [2; 33]])),
            (p("d"), StageResult::NoTree),
        ];
        assert_eq!(
            decode_stage_results(&encode_stage_results(&rs)).unwrap(),
            rs
        );
        let mut bad = encode_stage_results(&rs[..1]);
        let at = bad.len() - 8;
        bad[at] = 9;
        assert!(decode_stage_results(&bad).is_err());
    }

    #[test]
    fn root_ids_follow_the_cas_root() {
        let a = ekacas::Node::Symlink {
            target: ekacas::name::SymlinkTarget::new(b"x".to_vec()).unwrap(),
        };
        let b = ekacas::Node::Symlink {
            target: ekacas::name::SymlinkTarget::new(b"y".to_vec()).unwrap(),
        };
        assert_eq!(root_id(&a), root_id(&a.clone()));
        assert_ne!(root_id(&a), root_id(&b));
    }

    fn rec(raw: &[u8]) -> (ObjectKey, Vec<u8>) {
        let d = ekacas::Digest::of(raw);
        let r = epack::encode_record(
            ObjectKind::Chunk,
            d,
            epack::Codec::Raw,
            raw.len() as u32,
            raw,
            None,
        )
        .unwrap();
        let mut k = [0u8; 33];
        k[0] = ObjectKind::Chunk as u8;
        k[1..].copy_from_slice(d.as_bytes());
        (k, r.bytes)
    }

    #[tokio::test]
    async fn record_stream_round_trips() {
        let (k1, r1) = rec(b"one");
        let (k2, r2) = rec(b"two two");
        let mut out = StreamWriter::new(Vec::new());
        out.record(&r1).await.unwrap();
        out.absent(&k2).await.unwrap();
        out.record(&r2).await.unwrap();
        out.finish().await.unwrap();
        let framed = out.w;
        let mut src = crate::aio::FramedSource::new(&framed[..], u64::MAX);
        assert_eq!(
            read_item(&mut src).await.unwrap(),
            Some(StreamItem::Record(r1.clone()))
        );
        assert_eq!(
            read_item(&mut src).await.unwrap(),
            Some(StreamItem::Absent(k2))
        );
        assert_eq!(
            read_item(&mut src).await.unwrap(),
            Some(StreamItem::Record(r2.clone()))
        );
        assert_eq!(read_item(&mut src).await.unwrap(), None);
        // A truncated entry is an error, not an end.
        let mut e = Vec::new();
        encode_record_entry(&mut e, &r1);
        assert!(read_item(&mut &e[..e.len() - 1]).await.is_err());
        assert!(read_item(&mut &e[..3]).await.is_err());
        let mut bad = Vec::new();
        bad.extend_from_slice(&TAG_RECORD.to_le_bytes());
        bad.extend_from_slice(&(MAX_RECORD + 1).to_le_bytes());
        assert!(read_item(&mut &bad[..]).await.is_err());
        assert!(read_item(&mut &7u64.to_le_bytes()[..]).await.is_err());

        assert_eq!(record_key(&r1), Some(k1));
        assert!(verify_record(&r1, &k1).is_ok());
        assert!(verify_record(&r1, &k2).is_err());
        let mut c = r1.clone();
        *c.last_mut().unwrap() ^= 1;
        assert!(verify_record(&c, &k1).is_err());
        let mut long = r1.clone();
        long.push(0);
        assert!(verify_record(&long, &k1).is_err());
        // Refused on its header before any decompression (concern 281):
        // an unasked-for record, and one over its kind's cap.
        let junk = vec![0u8; 64];
        let d = ekacas::Digest::of(b"dir");
        let header_only = |raw_len| {
            epack::encode_record(
                ObjectKind::Directory,
                d,
                epack::Codec::Zstd,
                raw_len,
                &junk,
                None,
            )
            .unwrap()
            .bytes
        };
        let mut kd = [0u8; 33];
        kd[0] = ObjectKind::Directory as u8;
        kd[1..].copy_from_slice(d.as_bytes());
        assert_eq!(
            verify_record(&header_only(1 << 20), &k1),
            Err("not the object asked for".into())
        );
        let e = verify_record(&header_only(256 << 20), &kd).unwrap_err();
        assert!(e.contains("more than the"), "{e}");

        let mut p = epack::PackBuilder::published();
        p.push_bytes(&r1);
        p.push_bytes(&r2);
        let pack = p.finish();
        assert_eq!(split_records(&pack).unwrap(), vec![&r1[..], &r2[..]]);
        assert!(split_records(&pack[..pack.len() - 1]).is_err());
        assert!(split_records(&epack::PackBuilder::new(3).finish()).is_err());
    }

    #[derive(Default)]
    struct Sink {
        batches: Vec<usize>,
        pending: usize,
        committed: Vec<usize>,
        fail_ingest: bool,
    }

    impl PushSink for Sink {
        fn ingest(
            &mut self,
            records: Vec<Vec<u8>>,
        ) -> BoxFuture<'_, std::result::Result<IngestCounts, String>> {
            Box::pin(async move {
                if self.fail_ingest {
                    return Err("disk full".into());
                }
                self.batches.push(records.len());
                let mut c = IngestCounts::default();
                for r in &records {
                    let k = record_key(r).unwrap();
                    if verify_record(r, &k).is_ok() {
                        c.stored += 1;
                        self.pending += 1;
                    } else {
                        c.rejected += 1;
                    }
                }
                Ok(c)
            })
        }

        fn commit(&mut self) -> BoxFuture<'_, std::result::Result<(), String>> {
            Box::pin(async move {
                self.committed.push(std::mem::take(&mut self.pending));
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn receive_push_commits_windows_and_keeps_a_cut_stream() {
        let recs: Vec<(ObjectKey, Vec<u8>)> = (0..10u32).map(|i| rec(&[i as u8; 100])).collect();
        let mut body = Vec::new();
        for (i, (_, r)) in recs.iter().enumerate() {
            if i == 4 {
                let mut c = r.clone();
                *c.last_mut().unwrap() ^= 1;
                encode_record_entry(&mut body, &c);
            } else {
                encode_record_entry(&mut body, r);
            }
        }
        let n = recs[0].1.len() as u64;
        // A window of three records: commits after 3, 6, 9, then the tail.
        let mut sink = Sink::default();
        let sum = receive_push(
            &mut &body[..],
            &mut sink,
            CommitWindow::new(3 * n, Duration::from_secs(3600)),
        )
        .await
        .unwrap();
        assert_eq!(
            sum,
            PushSummary {
                received: 10,
                stored: 9,
                rejected: 1,
                commits: 4
            }
        );
        assert_eq!(sink.committed, vec![3, 2, 3, 1]);
        assert_eq!(PushSummary::decode(&sum.encode()).unwrap(), sum);

        // Cut in the middle of the eighth record: the seven whole ones are
        // committed, and the error is reported.
        let cut = body.len() - 2 * (n as usize + 16) - 5;
        let mut sink = Sink::default();
        let e = receive_push(&mut &body[..cut], &mut sink, CommitWindow::default())
            .await
            .unwrap_err();
        assert!(e.contains("reading"), "{e}");
        assert_eq!(sink.committed, vec![6]);

        // A store failure ends the stream.
        let mut sink = Sink {
            fail_ingest: true,
            ..Default::default()
        };
        assert!(
            receive_push(&mut &body[..], &mut sink, CommitWindow::default())
                .await
                .is_err()
        );
    }

    #[test]
    fn commit_window_by_bytes_and_time() {
        let mut w = CommitWindow::new(100, Duration::from_millis(20));
        assert!(!w.due());
        w.add(50);
        assert!(!w.due());
        w.add(50);
        assert!(w.due());
        w.reset();
        assert!(!w.due());
        w.add(1);
        std::thread::sleep(Duration::from_millis(30));
        assert!(w.due());
    }

    #[test]
    fn rejects_bad_counts_and_trailing_bytes() {
        let mut w = Writer::new();
        w.u64(u64::MAX);
        assert!(decode_manifests(&w.finish()).is_err());
        let mut b = InventoryDelta::default().encode();
        b.push(0);
        assert!(InventoryDelta::decode(&b).is_err());
        assert!(Reader::new(&[1, 2]).keys().is_err());
    }
}
