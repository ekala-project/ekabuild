//! Typed client calls of ekabuild's private CAS operations
//! ([`crate::cas`]), and the resumable transfer drivers built on them
//! ([`push_resumable`], [`fetch_resumable`]; `docs/m6-design.md` §6).

use std::collections::HashSet;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use ekabuild_core::StorePath;
use ekacas::pack::PackBuilder;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{ClientError, ClientResult, PrivateStream, WorkerClient};
use crate::cas::{
    self, BodySource, BoxFuture, CommitAck, CommitWindow, DeltaWant, InventoryDelta,
    MAX_DELTA_PAIRS, MAX_DELTA_RESPONSE, MAX_RESPONSE, ObjectKey, PathManifestBody, PushSummary,
    Reader, StageResult, StreamItem, SyncRequest, Writer,
};
use crate::peer::{
    NodeInfo, PeerFetchReport, PeerFetchRequest, PeerLoad, SignedGrant, WatchRequest,
};
use crate::worker::Op;

fn decode<T>(r: crate::error::Result<T>) -> ClientResult<T> {
    r.map_err(|e| ClientError::Protocol(e.to_string()))
}

impl<R, W> WorkerClient<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    /// `CasMissing`: the keys of `keys` the remote lacks.
    pub async fn cas_missing(&mut self, keys: &[ObjectKey]) -> ClientResult<Vec<ObjectKey>> {
        let mut w = Writer::new();
        w.keys(keys);
        let b = self
            .private_call(Op::CasMissing, &w.finish(), MAX_RESPONSE)
            .await?;
        let mut r = Reader::new(&b);
        let out = decode(r.keys())?;
        decode(r.end())?;
        Ok(out)
    }

    /// `CasPushPack`: store the records of a published pack (pending until
    /// a path refers to them). Returns how many were new.
    pub async fn cas_push_pack(&mut self, pack: &[u8]) -> ClientResult<u64> {
        let b = self.private_call(Op::CasPushPack, pack, 64).await?;
        let mut r = Reader::new(&b);
        let n = decode(r.u64())?;
        decode(r.end())?;
        Ok(n)
    }

    /// `CasAdoptPaths`: make paths valid from their encoded manifests,
    /// references first. Per path: `None` if it is valid now, or why not.
    pub async fn cas_adopt_paths(
        &mut self,
        manifests: &[Vec<u8>],
    ) -> ClientResult<Vec<(StorePath, Option<String>)>> {
        let b = self
            .private_call(
                Op::CasAdoptPaths,
                &cas::encode_adopt(manifests),
                MAX_RESPONSE,
            )
            .await?;
        decode(cas::decode_adopted(&b))
    }

    /// `CasManifests`: the manifests and object keys of the valid paths
    /// among `paths`.
    pub async fn cas_manifests(
        &mut self,
        paths: &[StorePath],
    ) -> ClientResult<Vec<PathManifestBody>> {
        let mut w = Writer::new();
        w.paths(paths.iter());
        let b = self
            .private_call(Op::CasManifests, &w.finish(), MAX_RESPONSE)
            .await?;
        decode(cas::decode_manifests(&b))
    }

    /// `CasFetch`: a published pack holding the objects `keys`.
    pub async fn cas_fetch(&mut self, keys: &[ObjectKey]) -> ClientResult<Vec<u8>> {
        let mut w = Writer::new();
        w.keys(keys);
        self.private_call(Op::CasFetch, &w.finish(), MAX_RESPONSE)
            .await
    }

    /// `CasPushStream`: push the record stream `body` produces
    /// ([`cas::encode_record_entry`] entries); the remote verifies and
    /// commits it window by window as it arrives.
    pub async fn cas_push_stream(
        &mut self,
        body: &mut (dyn BodySource + Send),
    ) -> ClientResult<PushSummary> {
        let b = self
            .private_call_streamed(Op::CasPushStream, body, 64)
            .await?;
        decode(PushSummary::decode(&b))
    }

    /// [`cas_push_stream`](Self::cas_push_stream), handing each durable
    /// commit acknowledgement to `on_ack` as it arrives, while the body is
    /// still being sent (`ekabuild-cas-stream-ack-1`; without it none
    /// arrive).
    pub async fn cas_push_stream_acked(
        &mut self,
        body: &mut (dyn BodySource + Send),
        on_ack: &mut (dyn FnMut(CommitAck) + Send),
    ) -> ClientResult<PushSummary> {
        let mut intercept = |m: &crate::daemon::StderrMessage| match CommitAck::from_stderr(m) {
            Some(a) => {
                on_ack(a);
                true
            }
            None => false,
        };
        let b = self
            .private_call_streamed_with(Op::CasPushStream, body, 64, Some(&mut intercept))
            .await?;
        decode(PushSummary::decode(&b))
    }

    /// `CasFetchStream`: the objects `keys` as a record stream, one entry
    /// per key in order, read as it arrives. Each record must still be
    /// verified ([`cas::verify_record`]).
    pub async fn cas_fetch_stream(
        &mut self,
        keys: &[ObjectKey],
    ) -> ClientResult<PrivateStream<'_, R>> {
        let mut w = Writer::new();
        w.keys(keys);
        self.private_call_stream_response(Op::CasFetchStream, &w.finish())
            .await
    }

    /// `CasDeltas`: per want, a `delta.v1` record from its base to its
    /// target of at most its budget, or `None`. The records are not
    /// verified here ([`DeltaSink::apply`] does).
    pub async fn cas_deltas(&mut self, wants: &[DeltaWant]) -> ClientResult<Vec<Option<Vec<u8>>>> {
        // Room for the framing of every answer besides the records.
        let max = MAX_DELTA_RESPONSE + 16 * wants.len() as u64 + 8;
        let b = self
            .private_call(Op::CasDeltas, &cas::encode_delta_wants(wants), max)
            .await?;
        let answers = decode(cas::decode_delta_answers(&b, wants.len()))?;
        Ok(answers.into_iter().map(|a| a.map(<[u8]>::to_vec)).collect())
    }

    /// `InventorySince`: the remote's valid paths changed since
    /// `(epoch, seq)`, or all of them (epoch 0 asks for everything). With
    /// `ekabuild-cas-sync-1` negotiated, the answer carries the root of
    /// each added path ([`InventoryDelta::roots`]).
    pub async fn inventory_since(&mut self, epoch: u64, seq: u64) -> ClientResult<InventoryDelta> {
        let roots = self.has_cas_sync();
        let b = self
            .private_call(
                Op::InventorySince,
                &cas::encode_inventory_since(epoch, seq, roots),
                MAX_RESPONSE,
            )
            .await?;
        decode(InventoryDelta::decode_with(&b, roots))
    }

    /// `CasSync` (`ekabuild-cas-sync-1`): the sync stream answering `req`,
    /// read as it arrives ([`PrivateStream::next_sync_item`]). Every
    /// record must still be verified, and every manifest resolved against
    /// the local store ([`crate::client::sync`]).
    pub async fn cas_sync(&mut self, req: &SyncRequest) -> ClientResult<PrivateStream<'_, R>> {
        self.private_call_stream_response(Op::CasSync, &req.encode())
            .await
    }

    /// `CasStage` (`ekabuild-cas-sync-1`): push the sync stream `body`
    /// produces; per path, what the remote did with it.
    pub async fn cas_stage(
        &mut self,
        body: &mut (dyn BodySource + Send),
    ) -> ClientResult<Vec<(StorePath, StageResult)>> {
        let b = self
            .private_call_streamed(Op::CasStage, body, MAX_RESPONSE)
            .await?;
        decode(cas::decode_stage_results(&b))
    }
}

/// The peer operations (`ekabuild-peer-1`, [`crate::peer`]).
impl<R, W> WorkerClient<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    /// `PeerHello`: send `me`, get the daemon's node information and the
    /// roles this session holds there.
    pub async fn peer_hello(&mut self, me: &NodeInfo) -> ClientResult<NodeInfo> {
        let b = self
            .private_call(Op::PeerHello, &me.encode(), 1 << 20)
            .await?;
        decode(NodeInfo::decode(&b))
    }

    /// `Ping`: the daemon's load.
    pub async fn ping(&mut self) -> ClientResult<PeerLoad> {
        let b = self.private_call(Op::Ping, &[], 1 << 10).await?;
        decode(PeerLoad::decode(&b))
    }

    /// `InventoryWatch`: the daemon's inventory journal from `req`, then
    /// every change as it happens; read it with
    /// [`PrivateStream::next_inventory`]. The stream does not end by
    /// itself: the session is dedicated to it.
    pub async fn inventory_watch(
        &mut self,
        req: &WatchRequest,
    ) -> ClientResult<PrivateStream<'_, R>> {
        self.private_call_stream_response(Op::InventoryWatch, &req.encode())
            .await
    }

    /// `PeerGrant`: present an orchestrator's grant, after which this
    /// session may read the granted paths' manifests and objects
    /// (`docs/m6-design.md` §4.2 step 4).
    pub async fn peer_grant(&mut self, grant: &SignedGrant) -> ClientResult<()> {
        self.private_call(Op::PeerGrant, &grant.encode(), 1 << 10)
            .await
            .map(drop)
    }

    /// `PeerFetch`: have the daemon fetch paths directly from another
    /// peer under a grant; its per-path report.
    pub async fn peer_fetch(&mut self, req: &PeerFetchRequest) -> ClientResult<PeerFetchReport> {
        let b = self
            .private_call(Op::PeerFetch, &req.encode(), 64 << 20)
            .await?;
        decode(PeerFetchReport::decode(&b))
    }
}

impl<R: AsyncRead + Unpin> PrivateStream<'_, R> {
    /// The next `InventoryWatch` entry; `None` if the daemon ended the
    /// stream. An error breaks the connection.
    pub async fn next_inventory(&mut self) -> ClientResult<Option<InventoryDelta>> {
        match self.next_item().await? {
            None => Ok(None),
            Some(StreamItem::Record(b)) => decode(crate::peer::decode_watch_entry(&b)).map(Some),
            Some(StreamItem::Absent(_)) => Err(ClientError::Protocol(
                "an absent-object entry in an inventory watch".into(),
            )),
        }
    }

    /// The next `InventoryWatch` entry of a watch that asked for chunk
    /// samples (`samples`) or not; `None` if the daemon ended the stream.
    pub async fn next_watch_entry(
        &mut self,
        samples: bool,
    ) -> ClientResult<Option<crate::peer::WatchEntry>> {
        self.next_watch_entry_with(samples, false).await
    }

    /// As [`Self::next_watch_entry`], for a watch that asked for roots
    /// (`roots`, `ekabuild-cas-sync-1`) or not.
    pub async fn next_watch_entry_with(
        &mut self,
        samples: bool,
        roots: bool,
    ) -> ClientResult<Option<crate::peer::WatchEntry>> {
        match self.next_item().await? {
            None => Ok(None),
            Some(StreamItem::Record(b)) => {
                decode(crate::peer::WatchEntry::decode_with(&b, samples, roots)).map(Some)
            }
            Some(StreamItem::Absent(_)) => Err(ClientError::Protocol(
                "an absent-object entry in an inventory watch".into(),
            )),
        }
    }
}

// ---------------------------------------------------------------------
// Resumable transfers (`docs/m6-design.md` §6.2)

/// Keys per `CasMissing` request.
pub const MISSING_KEYS: usize = 1 << 18;
/// Objects per `CasPushPack` or `CasFetch` pack (non-streaming peers): at
/// most 64 MiB of chunks, usually about 16 MiB.
pub const PACK_KEYS: usize = 1024;
/// Objects a streamed push reads from its source at once.
const SOURCE_KEYS: usize = 256;

/// A connection that CAS transfers run on and that can be re-opened after
/// it was lost.
pub trait CasLink: Send {
    type R: AsyncRead + Unpin + Send;
    type W: AsyncWrite + Unpin + Send;

    /// The client, if CAS operations may be used on the connection.
    fn client(&mut self) -> Option<&mut WorkerClient<Self::R, Self::W>>;

    /// Replace a lost connection with a new one.
    fn reconnect(&mut self) -> BoxFuture<'_, Result<(), String>>;
}

/// Where a push reads objects: published packs of the requested keys.
pub trait PackSource: Send + Sync {
    fn pack(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Vec<u8>, String>>;
}

/// Where a fetch stores objects.
pub trait PackSink: Send + Sync {
    /// Of `keys`, those not stored yet.
    fn missing(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Vec<ObjectKey>, String>>;

    /// Store a published pack of verified records **durably** (one commit
    /// window).
    fn commit_pack(&self, pack: Vec<u8>) -> BoxFuture<'static, Result<(), String>>;
}

/// Called with the keys of each window a push's receiver acknowledged as
/// durably committed (`ekabuild-cas-stream-ack-1`): committed progress,
/// reported while the stream is still running.
#[derive(Clone)]
pub struct AckHook(pub Arc<AckFn>);

/// The function of an [`AckHook`].
pub type AckFn = dyn Fn(&[ObjectKey]) + Send + Sync;

impl std::fmt::Debug for AckHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AckHook")
    }
}

/// How long a transfer keeps trying.
#[derive(Debug, Clone)]
pub struct ResumeOptions {
    /// Attempts in a row that make no progress (the missing set did not
    /// shrink) before giving up.
    pub max_stalls: u32,
    /// The receiver's commit window (fetch); tests shrink it.
    pub window: CommitWindow,
    /// Durable commit acknowledgements of a streamed push.
    pub on_ack: Option<AckHook>,
}

impl Default for ResumeOptions {
    fn default() -> Self {
        Self {
            max_stalls: 3,
            window: CommitWindow::default(),
            on_ack: None,
        }
    }
}

/// What a resumable transfer did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferReport {
    /// Record (or pack) bytes sent or received, every attempt included.
    pub bytes: u64,
    /// Key bytes of `CasMissing` and fetch requests.
    pub key_bytes: u64,
    /// Objects the receiver lacked at the start.
    pub objects: u64,
    /// Reconnections after a lost connection.
    pub resumes: u32,
    /// Records that failed verification and were sent again.
    pub rejected: u64,
    /// Whether the streamed operations were used.
    pub streamed: bool,
    /// Records of a streamed push the receiver acknowledged as durably
    /// committed (`ekabuild-cas-stream-ack-1`), every attempt included;
    /// they are never asked about or sent again.
    pub acked: u64,
}

/// Why a resumable transfer failed.
#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    /// The local side (the source of a push, the sink of a fetch) failed.
    #[error("{0}")]
    Local(String),
    /// The remote failed, refused, or could not be reached again.
    #[error("{0}")]
    Remote(String),
    /// The connection cannot carry CAS operations.
    #[error("the remote does not offer CAS transfers")]
    NoCas,
}

/// One attempt's failure.
pub(crate) enum Fail {
    Local(String),
    /// The remote's error, and whether the connection was lost.
    Remote(String, bool),
}

impl Fail {
    pub(crate) fn client(e: &ClientError, broken: bool) -> Self {
        Fail::Remote(e.to_string(), broken || !e.is_recoverable())
    }
}

/// Decides, after each attempt, whether to go on.
pub(crate) struct Attempts<'o> {
    pub(crate) opts: &'o ResumeOptions,
    pub(crate) stalls: u32,
    pub(crate) best: usize,
}

impl Attempts<'_> {
    /// `missing` objects remain at the start of an attempt.
    pub(crate) fn start(&mut self, missing: usize) {
        if missing < self.best {
            self.best = missing;
            self.stalls = 0;
        }
    }

    pub(crate) fn failed(&mut self, why: &str) -> Result<(), TransferError> {
        self.stalls += 1;
        if self.stalls > self.opts.max_stalls {
            return Err(TransferError::Remote(format!(
                "{why} (no progress after {} attempts)",
                self.stalls
            )));
        }
        Ok(())
    }
}

/// Handle one failed attempt: reconnect after a lost connection, give up
/// on a refusal or too many stalls.
pub(crate) async fn recover<L: CasLink + ?Sized>(
    link: &mut L,
    att: &mut Attempts<'_>,
    report: &mut TransferReport,
    fail: Fail,
) -> Result<(), TransferError> {
    match fail {
        Fail::Local(e) => Err(TransferError::Local(e)),
        Fail::Remote(e, false) => Err(TransferError::Remote(e)),
        Fail::Remote(e, true) => {
            att.failed(&e)?;
            tracing::info!("CAS transfer interrupted ({e}); reconnecting to resume");
            report.resumes += 1;
            link.reconnect().await.map_err(TransferError::Remote)
        }
    }
}

async fn remote_missing<R, W>(
    c: &mut WorkerClient<R, W>,
    keys: &[ObjectKey],
    report: &mut TransferReport,
) -> Result<Vec<ObjectKey>, Fail>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let mut out = Vec::new();
    for batch in keys.chunks(MISSING_KEYS) {
        report.key_bytes += 33 * batch.len() as u64;
        match c.cas_missing(batch).await {
            Ok(m) => out.extend(m),
            Err(e) => return Err(Fail::client(&e, c.is_broken())),
        }
    }
    Ok(out)
}

/// Push the objects `keys` to the remote, resuming after lost connections
/// (§6.2): each attempt asks `CasMissing` and sends only what is missing,
/// by `CasPushStream` when negotiated, else by `CasPushPack`. Records the
/// remote rejected are sent again. With `ekabuild-cas-stream-ack-1`, keys
/// the remote acknowledged as durably committed are dropped for good: a
/// resumed attempt starts after the last acknowledgement, without asking
/// about them ([`crate::cas`], "Commit acknowledgements").
pub async fn push_resumable<L: CasLink + ?Sized>(
    link: &mut L,
    keys: &[ObjectKey],
    src: &Arc<dyn PackSource>,
    opts: &ResumeOptions,
) -> Result<TransferReport, TransferError> {
    let mut report = TransferReport::default();
    let mut att = Attempts {
        opts,
        stalls: 0,
        best: usize::MAX,
    };
    let mut pending: Vec<ObjectKey> = keys.to_vec();
    let mut first = true;
    let mut ledger = AckLedger {
        durable: HashSet::new(),
        hook: opts.on_ack.clone(),
    };
    loop {
        pending.retain(|k| !ledger.durable.contains(k));
        let c = link.client().ok_or(TransferError::NoCas)?;
        let missing = match remote_missing(c, &pending, &mut report).await {
            Ok(m) => m,
            Err(f) => {
                recover(link, &mut att, &mut report, f).await?;
                continue;
            }
        };
        if first {
            report.objects = missing.len() as u64;
            first = false;
        }
        if missing.is_empty() {
            return Ok(report);
        }
        att.start(missing.len());
        let res = if c.has_cas_stream() {
            report.streamed = true;
            push_stream(c, &missing, src, &mut report, &mut ledger).await
        } else {
            push_packs(c, &missing, src, &mut report).await
        };
        pending = missing;
        match res {
            Ok(0) => return Ok(report),
            Ok(rejected) => {
                report.rejected += rejected;
                att.failed(&format!("the remote rejected {rejected} records"))?;
            }
            Err(f) => recover(link, &mut att, &mut report, f).await?,
        }
    }
}

/// What a push's receiver acknowledged as durable, over every attempt.
struct AckLedger {
    durable: HashSet<ObjectKey>,
    hook: Option<AckHook>,
}

/// One stream's acknowledgements: `sent` holds the key of each record
/// entry in stream order (`None`: a record without a readable header,
/// which the receiver rejects).
struct StreamAcks<'l> {
    ledger: &'l mut AckLedger,
    sent: Arc<Mutex<Vec<Option<ObjectKey>>>>,
    last: CommitAck,
    acked: u64,
}

impl StreamAcks<'_> {
    fn on_ack(&mut self, ack: CommitAck) {
        let sent = match self.sent.lock() {
            Ok(s) => s,
            Err(p) => p.into_inner(),
        };
        // Records not sent yet, or an ack going backwards: ignored (the
        // next `CasMissing` is exact anyway).
        if ack.records > sent.len() as u64
            || ack.records < self.last.records
            || ack.rejected < self.last.rejected
        {
            tracing::warn!(
                "ignoring a commit acknowledgement of {} records ({} sent, {} acknowledged)",
                ack.records,
                sent.len(),
                self.last.records
            );
            return;
        }
        let window = &sent[self.last.records as usize..ack.records as usize];
        // A window with rejections stays doubtful: `CasMissing` finds
        // which records to send again.
        if ack.rejected == self.last.rejected {
            let keys: Vec<ObjectKey> = window.iter().flatten().copied().collect();
            self.acked += keys.len() as u64;
            self.ledger.durable.extend(keys.iter().copied());
            if let Some(h) = &self.ledger.hook {
                (h.0)(&keys);
            }
        }
        self.last = ack;
    }
}

/// The body of a streamed push: the records of `keys`, read from the
/// source [`SOURCE_KEYS`] at a time.
struct PushBody {
    src: Arc<dyn PackSource>,
    keys: Vec<ObjectKey>,
    pos: usize,
    sent: Arc<AtomicU64>,
    /// The key of each record entry produced, in order (for acks).
    sent_keys: Arc<Mutex<Vec<Option<ObjectKey>>>>,
    /// The source's failure (the upload fails with a local error).
    source_error: Option<String>,
}

impl BodySource for PushBody {
    fn next_chunk(&mut self) -> BoxFuture<'_, io::Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            if self.pos >= self.keys.len() {
                return Ok(None);
            }
            let end = (self.pos + SOURCE_KEYS).min(self.keys.len());
            let batch = self.keys[self.pos..end].to_vec();
            self.pos = end;
            let fail = |this: &mut Self, e: String| {
                this.source_error = Some(e.clone());
                io::Error::other(e)
            };
            let pack = match self.src.pack(batch).await {
                Ok(p) => p,
                Err(e) => return Err(fail(self, e)),
            };
            let recs = match cas::split_records(&pack) {
                Ok(r) => r,
                Err(e) => return Err(fail(self, format!("bad pack from the source: {e}"))),
            };
            let mut out = Vec::with_capacity(pack.len() + 16 * recs.len());
            {
                let mut sent = match self.sent_keys.lock() {
                    Ok(s) => s,
                    Err(p) => p.into_inner(),
                };
                for r in recs {
                    cas::encode_record_entry(&mut out, r);
                    sent.push(cas::record_key(r));
                }
            }
            self.sent.fetch_add(out.len() as u64, Ordering::Relaxed);
            Ok(Some(out))
        })
    }
}

async fn push_stream<R, W>(
    c: &mut WorkerClient<R, W>,
    missing: &[ObjectKey],
    src: &Arc<dyn PackSource>,
    report: &mut TransferReport,
    ledger: &mut AckLedger,
) -> Result<u64, Fail>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let sent = Arc::new(AtomicU64::new(0));
    let sent_keys = Arc::new(Mutex::new(Vec::new()));
    let mut body = PushBody {
        src: Arc::clone(src),
        keys: missing.to_vec(),
        pos: 0,
        sent: Arc::clone(&sent),
        sent_keys: Arc::clone(&sent_keys),
        source_error: None,
    };
    let mut acks = StreamAcks {
        ledger,
        sent: sent_keys,
        last: CommitAck::default(),
        acked: 0,
    };
    let res = if c.has_cas_stream_ack() {
        c.cas_push_stream_acked(&mut body, &mut |a| acks.on_ack(a))
            .await
    } else {
        c.cas_push_stream(&mut body).await
    };
    report.acked += acks.acked;
    report.bytes += sent.load(Ordering::Relaxed);
    match res {
        Ok(s) => Ok(s.rejected),
        Err(_) if body.source_error.is_some() => {
            Err(Fail::Local(body.source_error.take().unwrap_or_default()))
        }
        Err(e) => Err(Fail::client(&e, c.is_broken())),
    }
}

async fn push_packs<R, W>(
    c: &mut WorkerClient<R, W>,
    missing: &[ObjectKey],
    src: &Arc<dyn PackSource>,
    report: &mut TransferReport,
) -> Result<u64, Fail>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    for batch in missing.chunks(PACK_KEYS) {
        let pack = src.pack(batch.to_vec()).await.map_err(Fail::Local)?;
        report.bytes += pack.len() as u64;
        if let Err(e) = c.cas_push_pack(&pack).await {
            return Err(Fail::client(&e, c.is_broken()));
        }
    }
    Ok(0)
}

/// Fetch the objects `keys` from the remote into `sink`, resuming after
/// lost connections (§6.2): each attempt asks the sink what is still
/// missing and fetches only that, by `CasFetchStream` when negotiated
/// (verifying every record as it arrives and committing every window),
/// else by `CasFetch`. Records that fail verification are fetched again.
pub async fn fetch_resumable<L: CasLink + ?Sized>(
    link: &mut L,
    keys: &[ObjectKey],
    sink: &Arc<dyn PackSink>,
    opts: &ResumeOptions,
) -> Result<TransferReport, TransferError> {
    let mut report = TransferReport::default();
    let mut att = Attempts {
        opts,
        stalls: 0,
        best: usize::MAX,
    };
    let mut pending: Vec<ObjectKey> = keys.to_vec();
    let mut first = true;
    loop {
        let missing = sink.missing(pending).await.map_err(TransferError::Local)?;
        if first {
            report.objects = missing.len() as u64;
            first = false;
        }
        if missing.is_empty() {
            return Ok(report);
        }
        att.start(missing.len());
        let c = link.client().ok_or(TransferError::NoCas)?;
        let res = if c.has_cas_stream() {
            report.streamed = true;
            fetch_stream(c, &missing, sink, &mut report, opts).await
        } else {
            fetch_packs(c, &missing, sink, &mut report).await
        };
        pending = missing;
        match res {
            Ok(0) => return Ok(report),
            Ok(rejected) => {
                report.rejected += rejected;
                att.failed(&format!("{rejected} records failed verification"))?;
            }
            Err(f) => recover(link, &mut att, &mut report, f).await?,
        }
    }
}

/// A receiver's uncommitted, verified records.
pub(crate) struct FetchWindow {
    pack: PackBuilder,
    records: usize,
    window: CommitWindow,
}

impl FetchWindow {
    pub(crate) fn new(window: CommitWindow) -> Self {
        Self {
            pack: PackBuilder::published(),
            records: 0,
            window,
        }
    }

    pub(crate) fn push(&mut self, rec: &[u8]) {
        self.pack.push_bytes(rec);
        self.records += 1;
        self.window.add(rec.len() as u64);
    }

    pub(crate) fn due(&self) -> bool {
        self.window.due()
    }

    pub(crate) async fn commit(&mut self, sink: &Arc<dyn PackSink>) -> Result<(), Fail> {
        if self.records == 0 {
            return Ok(());
        }
        let pack = std::mem::replace(&mut self.pack, PackBuilder::published()).finish();
        self.records = 0;
        self.window.reset();
        sink.commit_pack(pack).await.map_err(Fail::Local)
    }
}

pub(crate) fn hex_key(k: &ObjectKey) -> String {
    k.iter().map(|b| format!("{b:02x}")).collect()
}

async fn fetch_stream<R, W>(
    c: &mut WorkerClient<R, W>,
    missing: &[ObjectKey],
    sink: &Arc<dyn PackSink>,
    report: &mut TransferReport,
    opts: &ResumeOptions,
) -> Result<u64, Fail>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let mut rejected = 0u64;
    let mut win = FetchWindow::new(opts.window.clone());
    for batch in missing.chunks(cas::STREAM_KEYS) {
        report.key_bytes += 33 * batch.len() as u64;
        let res: Result<(), Fail> = async {
            let mut s = match c.cas_fetch_stream(batch).await {
                Ok(s) => s,
                Err(e) => {
                    return Err(Fail::Remote(e.to_string(), !e.is_recoverable()));
                }
            };
            let lost = |e: ClientError| Fail::Remote(e.to_string(), true);
            for key in batch {
                match s.next_item().await.map_err(lost)? {
                    Some(StreamItem::Record(r)) => {
                        report.bytes += r.len() as u64;
                        match cas::verify_record(&r, key) {
                            Ok(()) => win.push(&r),
                            Err(e) => {
                                tracing::warn!(
                                    "rejected object {} from the remote: {e}",
                                    hex_key(key)
                                );
                                rejected += 1;
                            }
                        }
                    }
                    Some(StreamItem::Absent(k)) if k == *key => {
                        // The stream is still in step: read it to its end
                        // so that the connection stays usable.
                        while s.next_item().await.map_err(lost)?.is_some() {}
                        return Err(Fail::Remote(
                            format!("the remote no longer has object {}", hex_key(key)),
                            false,
                        ));
                    }
                    Some(StreamItem::Absent(_)) => {
                        return Err(Fail::Remote(
                            "protocol error: an entry for another object".into(),
                            true,
                        ));
                    }
                    None => {
                        return Err(Fail::Remote(
                            "protocol error: the object stream ended early".into(),
                            true,
                        ));
                    }
                }
                if win.window.due() {
                    win.commit(sink).await?;
                }
            }
            match s.next_item().await.map_err(lost)? {
                None => Ok(()),
                Some(_) => Err(Fail::Remote(
                    "protocol error: more objects than asked for".into(),
                    true,
                )),
            }
        }
        .await;
        if let Err(f) = res {
            // Verified records are kept even after a cut: a retry fetches
            // only what is still missing.
            if let Err(Fail::Local(e)) = win.commit(sink).await {
                return Err(Fail::Local(e));
            }
            return Err(f);
        }
    }
    win.commit(sink).await?;
    Ok(rejected)
}

async fn fetch_packs<R, W>(
    c: &mut WorkerClient<R, W>,
    missing: &[ObjectKey],
    sink: &Arc<dyn PackSink>,
    report: &mut TransferReport,
) -> Result<u64, Fail>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let mut rejected = 0u64;
    for batch in missing.chunks(PACK_KEYS) {
        report.key_bytes += 33 * batch.len() as u64;
        let pack = match c.cas_fetch(batch).await {
            Ok(p) => p,
            Err(e) => return Err(Fail::client(&e, c.is_broken())),
        };
        report.bytes += pack.len() as u64;
        let recs = cas::split_records(&pack)
            .map_err(|e| Fail::Remote(format!("bad pack from the remote: {e}"), false))?;
        if recs.len() != batch.len() {
            return Err(Fail::Remote(
                format!(
                    "the remote sent {} objects for {} keys",
                    recs.len(),
                    batch.len()
                ),
                false,
            ));
        }
        let mut good = PackBuilder::published();
        for (r, key) in recs.iter().zip(batch) {
            match cas::verify_record(r, key) {
                Ok(()) => {
                    good.push_bytes(r);
                }
                Err(e) => {
                    tracing::warn!("rejected object {} from the remote: {e}", hex_key(key));
                    rejected += 1;
                }
            }
        }
        if !good.is_empty() {
            sink.commit_pack(good.finish()).await.map_err(Fail::Local)?;
        }
    }
    Ok(rejected)
}

/// The asking side of on-demand deltas (`CasDeltas`, `docs/m6-design.md`
/// §7, M6c): the store that lacks a target's chunks and holds an older
/// version of the file.
pub trait DeltaSink: Send + Sync {
    /// The deltas worth asking for the paths `manifests` (encoded
    /// `ekm.v1`), given the objects of theirs this store lacks: for target
    /// files with missing chunks, a base blob this store holds (chosen by
    /// name, [`ekacas::delta_base`]) and a budget below what the missing
    /// chunks would cost.
    fn wants(
        &self,
        manifests: Vec<(StorePath, Vec<u8>)>,
        missing: Vec<ObjectKey>,
    ) -> BoxFuture<'static, Result<Vec<DeltaWant>, String>>;

    /// Verify `record` as the delta of `want`, apply it to the base, check
    /// the output is the target blob, and store the target's missing
    /// objects **durably**. An error leaves them missing (they are fetched
    /// as chunks).
    fn apply(&self, want: DeltaWant, record: Vec<u8>) -> BoxFuture<'static, Result<(), String>>;
}

/// What [`fetch_deltas`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeltaReport {
    /// Pairs asked.
    pub asked: u64,
    /// Deltas received.
    pub received: u64,
    /// Deltas applied (their targets are stored now).
    pub applied: u64,
    /// Deltas that failed verification or could not be applied.
    pub failed: u64,
    /// Response bytes (records and framing).
    pub bytes: u64,
    /// Request bytes.
    pub request_bytes: u64,
}

/// Ask `c` for the deltas `sink` wants for `manifests` and apply them,
/// before the objects are fetched (whatever a delta stored is then no
/// longer missing). Never fails the transfer: a refused or failed request
/// stops asking, a delta that does not verify only leaves its chunks
/// missing. Requests are cut so that at most [`MAX_DELTA_PAIRS`] pairs
/// and about half of [`MAX_DELTA_RESPONSE`] of budgets go in one.
pub async fn fetch_deltas<R, W>(
    c: &mut WorkerClient<R, W>,
    sink: &Arc<dyn DeltaSink>,
    manifests: Vec<(StorePath, Vec<u8>)>,
    missing: Vec<ObjectKey>,
) -> DeltaReport
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let mut report = DeltaReport::default();
    if !c.has_cas_delta() || missing.is_empty() || manifests.is_empty() {
        return report;
    }
    let wants = match sink.wants(manifests, missing).await {
        Ok(w) => w,
        Err(e) => {
            tracing::debug!("no deltas: {e}");
            return report;
        }
    };
    let mut rest: &[DeltaWant] = &wants;
    while !rest.is_empty() {
        let mut n = 0;
        let mut budget = 0u64;
        while n < rest.len() && n < MAX_DELTA_PAIRS {
            let b = rest[n].budget.min(MAX_DELTA_RESPONSE);
            if n > 0 && budget + b > MAX_DELTA_RESPONSE / 2 {
                break;
            }
            budget += b;
            n += 1;
        }
        let (batch, tail) = rest.split_at(n);
        rest = tail;
        report.asked += batch.len() as u64;
        report.request_bytes += 8 + 72 * batch.len() as u64;
        let answers = match c.cas_deltas(batch).await {
            Ok(a) => a,
            Err(e) => {
                tracing::debug!("CasDeltas failed, fetching chunks: {e}");
                break;
            }
        };
        report.bytes += 8;
        for (want, rec) in batch.iter().zip(answers) {
            report.bytes += 8;
            let Some(rec) = rec else { continue };
            report.received += 1;
            report.bytes += 8 + rec.len() as u64;
            match sink.apply(*want, rec).await {
                Ok(()) => report.applied += 1,
                Err(e) => {
                    report.failed += 1;
                    tracing::warn!("a delta failed, fetching its target's chunks: {e}");
                }
            }
        }
    }
    report
}
