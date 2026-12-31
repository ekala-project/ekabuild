//! An in-memory CAS peer for the streamed-transfer tests: a server
//! (`serve_connection` with a handler for the private CAS ops), a client
//! link whose connections can be cut after a byte budget (the server task
//! is aborted then, losing whatever it had not committed, as a crash
//! would), and object generators.

#![allow(clippy::unwrap_used, clippy::expect_used, dead_code, unreachable_pub)]

use std::collections::{HashMap, HashSet};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use ekabuild_core::StoreDir;
use ekabuild_wire::cas::{
    self, BoxFuture, CommitAck, CommitWindow, FetchSource, IngestCounts, MAX_REQUEST, ObjectKey,
    PushSink, Reader, StreamWriter, Writer,
};
use ekabuild_wire::client::cas::{CasLink, PackSink, PackSource};
use ekabuild_wire::client::{WorkerClient, WorkerClientConfig};
use ekabuild_wire::daemon::{
    Logger, NarSink, OpContext, OpError, OpHandler, OpResult, Payload, ServerConfig,
    ServerConnection, serve_connection,
};
use ekabuild_wire::version::{
    FEATURE_EKABUILD_CAS, FEATURE_EKABUILD_CAS_STREAM, FEATURE_EKABUILD_CAS_STREAM_ACK,
};
use ekabuild_wire::worker::Op;
use ekacas::Digest;
use ekacas::pack::{Codec, ObjectKind, PackBuilder, encode_record};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, ReadHalf, WriteHalf, split};
use tokio::task::{AbortHandle, JoinHandle};

/// SplitMix64.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next() % (hi - lo + 1)
    }
}

pub fn key_of(kind: ObjectKind, d: &Digest) -> ObjectKey {
    let mut k = [0u8; 33];
    k[0] = kind as u8;
    k[1..].copy_from_slice(d.as_bytes());
    k
}

/// A raw chunk record of `raw`, and its key.
pub fn chunk_record(raw: &[u8]) -> (ObjectKey, Vec<u8>) {
    let d = Digest::of(raw);
    let rec = encode_record(
        ObjectKind::Chunk,
        d,
        Codec::Raw,
        raw.len() as u32,
        raw,
        None,
    )
    .unwrap();
    (key_of(ObjectKind::Chunk, &d), rec.bytes)
}

/// `n` distinct chunks of 1–16 KiB.
pub fn objects(seed: u64, n: usize) -> Vec<(ObjectKey, Vec<u8>)> {
    let mut rng = Rng(seed);
    (0..n)
        .map(|_| {
            let len = rng.range(1024, 16 * 1024) as usize;
            let mut raw = vec![0u8; len];
            for b in raw.chunks_mut(8) {
                let v = rng.next().to_le_bytes();
                b.copy_from_slice(&v[..b.len()]);
            }
            chunk_record(&raw)
        })
        .collect()
}

/// Flip a byte of a record's data (it no longer hashes to its key).
pub fn corrupt(rec: &[u8]) -> Vec<u8> {
    let mut r = rec.to_vec();
    let last = r.len() - 1;
    r[last] ^= 0x55;
    r
}

// ---------------------------------------------------------------------
// The server

/// Makes a served record on demand.
pub type Generator = Arc<dyn Fn(&ObjectKey) -> Option<Vec<u8>> + Send + Sync>;

/// What the in-memory peer holds.
#[derive(Default)]
pub struct Shared {
    /// Committed objects (the receiver of a push).
    pub committed: Mutex<HashMap<ObjectKey, Vec<u8>>>,
    /// Objects it serves (the sender of a fetch).
    pub objects: Mutex<HashMap<ObjectKey, Vec<u8>>>,
    /// Served corrupted, once each.
    pub corrupt_once: Mutex<HashSet<ObjectKey>>,
    /// The push receiver's commit window.
    pub window: AtomicU64,
    /// Push-receiver batches: the largest seen (bytes).
    pub max_batch: AtomicU64,
    /// Commits made.
    pub commits: AtomicU64,
    /// Keep nothing (memory test): only remember keys.
    pub discard: AtomicBool,
    /// Generates served objects on the fly (memory test).
    pub generator: Mutex<Option<Generator>>,
    /// Commit acknowledgements the push receiver sent.
    pub acks: Mutex<Vec<CommitAck>>,
}

impl Shared {
    pub fn new(window: u64) -> Arc<Self> {
        let s = Self::default();
        s.window.store(window, Ordering::Relaxed);
        Arc::new(s)
    }

    fn serve(&self, k: &ObjectKey) -> Option<Vec<u8>> {
        let gen_ = self.generator.lock().unwrap().clone();
        let rec = match gen_ {
            Some(g) => g(k),
            None => self.objects.lock().unwrap().get(k).cloned(),
        }?;
        if self.corrupt_once.lock().unwrap().remove(k) {
            return Some(corrupt(&rec));
        }
        Some(rec)
    }
}

struct MemPushSink {
    s: Arc<Shared>,
    pending: Vec<(ObjectKey, Vec<u8>)>,
    /// The session's logger, when it negotiated commit acks.
    acks: Option<Logger>,
}

impl PushSink for MemPushSink {
    fn ingest(&mut self, records: Vec<Vec<u8>>) -> BoxFuture<'_, Result<IngestCounts, String>> {
        Box::pin(async move {
            let bytes: u64 = records.iter().map(|r| r.len() as u64).sum();
            self.s.max_batch.fetch_max(bytes, Ordering::Relaxed);
            let mut c = IngestCounts::default();
            let discard = self.s.discard.load(Ordering::Relaxed);
            for r in records {
                let Some(k) = cas::record_key(&r) else {
                    c.rejected += 1;
                    continue;
                };
                if cas::verify_record(&r, &k).is_err() {
                    c.rejected += 1;
                    continue;
                }
                c.stored += 1;
                self.pending.push((k, if discard { Vec::new() } else { r }));
            }
            Ok(c)
        })
    }

    fn commit(&mut self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut m = self.s.committed.lock().unwrap();
            m.extend(self.pending.drain(..));
            self.s.commits.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
    }

    fn committed(&mut self, ack: CommitAck) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Some(l) = &self.acks {
                self.s.acks.lock().unwrap().push(ack);
                ack.send(l).await;
            }
        })
    }
}

struct MemSource(Arc<Shared>);

impl FetchSource for MemSource {
    fn read(
        &mut self,
        keys: Arc<[ObjectKey]>,
        start: usize,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<Vec<Option<Vec<u8>>>, String>> {
        Box::pin(async move {
            let mut out = Vec::new();
            let mut bytes = 0;
            for k in &keys[start..] {
                if !out.is_empty() && bytes >= max_bytes {
                    break;
                }
                let r = self.0.serve(k);
                bytes += r.as_ref().map_or(0, |r| r.len() as u64);
                out.push(r);
            }
            Ok(out)
        })
    }
}

pub struct Handler(pub Arc<Shared>);

fn body_keys(b: &[u8]) -> Vec<ObjectKey> {
    let mut r = Reader::new(b);
    let k = r.keys().unwrap();
    r.end().unwrap();
    k
}

impl OpHandler for Handler {
    fn private_op(
        &mut self,
        cx: &OpContext,
        op: Op,
        payload: &mut Payload<'_>,
    ) -> impl Future<Output = OpResult<Vec<u8>>> + Send {
        let s = Arc::clone(&self.0);
        let acks = cx
            .version
            .has_feature(FEATURE_EKABUILD_CAS_STREAM_ACK)
            .then(|| cx.logger.clone());
        async move {
            if op == Op::CasPushStream {
                let window =
                    CommitWindow::new(s.window.load(Ordering::Relaxed), Duration::from_secs(3600));
                let mut sink = MemPushSink {
                    s: Arc::clone(&s),
                    pending: Vec::new(),
                    acks,
                };
                let sum = cas::receive_push(payload, &mut sink, window)
                    .await
                    .map_err(OpError::new)?;
                return Ok(sum.encode());
            }
            let body = payload
                .read_to_end_bounded(MAX_REQUEST)
                .await
                .map_err(|e| OpError::new(e.to_string()))?;
            match op {
                Op::CasMissing => {
                    let keys = body_keys(&body);
                    let m = s.committed.lock().unwrap();
                    let miss: Vec<ObjectKey> =
                        keys.into_iter().filter(|k| !m.contains_key(k)).collect();
                    let mut w = Writer::new();
                    w.keys(&miss);
                    Ok(w.finish())
                }
                Op::CasPushPack => {
                    let recs = cas::split_records(&body).map_err(OpError::new)?;
                    let mut m = s.committed.lock().unwrap();
                    for r in &recs {
                        let k = cas::record_key(r).unwrap();
                        cas::verify_record(r, &k).map_err(OpError::new)?;
                        m.insert(k, r.to_vec());
                    }
                    let mut w = Writer::new();
                    w.u64(recs.len() as u64);
                    Ok(w.finish())
                }
                Op::CasFetch => {
                    let mut b = PackBuilder::published();
                    for k in body_keys(&body) {
                        let r = s.serve(&k).ok_or_else(|| OpError::new("no such object"))?;
                        b.push_bytes(&r);
                    }
                    Ok(b.finish())
                }
                _ => Err(OpError::unsupported(op)),
            }
        }
    }

    fn private_stream(
        &mut self,
        _: &OpContext,
        _op: Op,
        body: Vec<u8>,
        out: &mut StreamWriter<NarSink>,
    ) -> impl Future<Output = OpResult<()>> + Send {
        let s = Arc::clone(&self.0);
        async move {
            cas::serve_fetch(body_keys(&body), out, &mut MemSource(s))
                .await
                .map_err(OpError::new)
        }
    }
}

// ---------------------------------------------------------------------
// Cuttable connections

/// Byte counters and the cut of the current connection.
#[derive(Default)]
pub struct Wire {
    /// Bytes the client wrote / read, every connection.
    pub up: AtomicU64,
    pub down: AtomicU64,
    /// Bytes left before the current connection is cut.
    budget: AtomicU64,
    server: Mutex<Option<AbortHandle>>,
}

impl Wire {
    /// Take `n` bytes of the budget; how many may pass (0: cut now).
    fn take(&self, n: usize) -> usize {
        let left = self.budget.load(Ordering::Relaxed);
        let n = (n as u64).min(left);
        self.budget.fetch_sub(n, Ordering::Relaxed);
        if n == 0 {
            // The remote dies with the connection: what it had not
            // committed is gone.
            if let Some(h) = self.server.lock().unwrap().take() {
                h.abort();
            }
        }
        n as usize
    }
}

fn cut() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "connection cut (test)")
}

pub struct CutRead(ReadHalf<DuplexStream>, Arc<Wire>);
pub struct CutWrite(WriteHalf<DuplexStream>, Arc<Wire>);

impl AsyncRead for CutRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let allow = this.1.take(buf.remaining());
        if allow == 0 {
            return Poll::Ready(Err(cut()));
        }
        let mut tmp = vec![0u8; allow];
        let mut rb = ReadBuf::new(&mut tmp);
        match Pin::new(&mut this.0).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                // Give back what was not used.
                this.1
                    .budget
                    .fetch_add((allow - n) as u64, Ordering::Relaxed);
                this.1.down.fetch_add(n as u64, Ordering::Relaxed);
                buf.put_slice(rb.filled());
                Poll::Ready(Ok(()))
            }
            other => {
                this.1.budget.fetch_add(allow as u64, Ordering::Relaxed);
                other
            }
        }
    }
}

impl AsyncWrite for CutWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let allow = this.1.take(buf.len());
        if allow == 0 {
            return Poll::Ready(Err(cut()));
        }
        match Pin::new(&mut this.0).poll_write(cx, &buf[..allow]) {
            Poll::Ready(Ok(n)) => {
                this.1
                    .budget
                    .fetch_add((allow - n) as u64, Ordering::Relaxed);
                this.1.up.fetch_add(n as u64, Ordering::Relaxed);
                Poll::Ready(Ok(n))
            }
            other => {
                this.1.budget.fetch_add(allow as u64, Ordering::Relaxed);
                other
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

/// Duplex buffer size: bytes in flight that a cut can lose besides the
/// receiver's window.
pub const PIPE: usize = 64 << 10;

/// The CAS features a side offers: with `stream`, the streamed transfers
/// and their commit acks.
pub fn features(stream: bool) -> Vec<&'static str> {
    let mut f = vec![FEATURE_EKABUILD_CAS];
    if stream {
        f.extend([FEATURE_EKABUILD_CAS_STREAM, FEATURE_EKABUILD_CAS_STREAM_ACK]);
    }
    f
}

/// The streamed transfers without commit acks (`ekabuild-cas-stream-1`
/// alone, as a peer from before them).
pub fn features_without_acks() -> Vec<&'static str> {
    vec![FEATURE_EKABUILD_CAS, FEATURE_EKABUILD_CAS_STREAM]
}

/// Serves one connection (the server end of a duplex pipe), advertising
/// these features.
pub type Spawn = Arc<dyn Fn(DuplexStream, Vec<&'static str>) -> JoinHandle<()> + Send + Sync>;

/// The in-memory peer as a [`Spawn`].
pub fn mem_server(shared: Arc<Shared>) -> Spawn {
    Arc::new(move |s, feats| {
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let (r, w) = split(s);
            let mut cfg = ServerConfig::new(true);
            cfg.version = cfg.version.clone().with_features(feats);
            let Ok(conn) = ServerConnection::handshake(r, w, cfg).await else {
                return;
            };
            let mut h = Handler(shared);
            let _ = serve_connection(conn, &mut h).await;
        })
    })
}

/// A client link to a peer. Connection `i` is cut after `budgets[i]`
/// bytes (later ones are not cut).
pub struct TestLink {
    pub spawn: Spawn,
    pub wire: Arc<Wire>,
    pub budgets: Vec<u64>,
    pub connections: usize,
    /// Features the server advertises / the client offers.
    pub server_features: Vec<&'static str>,
    pub client_features: Vec<&'static str>,
    client: Option<WorkerClient<CutRead, CutWrite>>,
}

impl TestLink {
    pub async fn new(
        shared: Arc<Shared>,
        budgets: Vec<u64>,
        server_stream: bool,
        client_stream: bool,
    ) -> Self {
        Self::with_server(mem_server(shared), budgets, server_stream, client_stream).await
    }

    pub async fn with_server(
        spawn: Spawn,
        budgets: Vec<u64>,
        server_stream: bool,
        client_stream: bool,
    ) -> Self {
        Self::with_features(
            spawn,
            budgets,
            features(server_stream),
            features(client_stream),
        )
        .await
    }

    pub async fn with_features(
        spawn: Spawn,
        budgets: Vec<u64>,
        server_features: Vec<&'static str>,
        client_features: Vec<&'static str>,
    ) -> Self {
        let mut l = Self {
            spawn,
            wire: Arc::new(Wire::default()),
            budgets,
            connections: 0,
            server_features,
            client_features,
            client: None,
        };
        l.open().await.unwrap();
        l
    }

    pub fn client_mut(&mut self) -> &mut WorkerClient<CutRead, CutWrite> {
        self.client.as_mut().unwrap()
    }

    async fn open(&mut self) -> Result<(), String> {
        let budget = self
            .budgets
            .get(self.connections)
            .copied()
            .unwrap_or(u64::MAX);
        self.connections += 1;
        self.wire.budget.store(budget, Ordering::Relaxed);
        let (c, s) = tokio::io::duplex(PIPE);
        let task = (self.spawn)(s, self.server_features.clone());
        *self.wire.server.lock().unwrap() = Some(task.abort_handle());
        let (r, w) = split(c);
        let mut cfg = WorkerClientConfig::new(StoreDir::default());
        cfg.version = cfg.version.with_features(self.client_features.clone());
        let c = WorkerClient::handshake(
            CutRead(r, Arc::clone(&self.wire)),
            CutWrite(w, Arc::clone(&self.wire)),
            cfg,
        )
        .await
        .map_err(|e| e.to_string())?;
        self.client = Some(c);
        Ok(())
    }
}

impl CasLink for TestLink {
    type R = CutRead;
    type W = CutWrite;

    fn client(&mut self) -> Option<&mut WorkerClient<CutRead, CutWrite>> {
        self.client.as_mut()
    }

    fn reconnect(&mut self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.client = None;
            self.open().await
        })
    }
}

// ---------------------------------------------------------------------
// Local sides

/// A push source over a map of records (optionally corrupting some once).
pub struct MapSource {
    pub records: HashMap<ObjectKey, Vec<u8>>,
    pub corrupt_once: Mutex<HashSet<ObjectKey>>,
}

impl PackSource for MapSource {
    fn pack(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Vec<u8>, String>> {
        let mut b = PackBuilder::published();
        for k in &keys {
            let Some(r) = self.records.get(k) else {
                return Box::pin(async { Err("no such object (source)".into()) });
            };
            if self.corrupt_once.lock().unwrap().remove(k) {
                b.push_bytes(&corrupt(r));
            } else {
                b.push_bytes(r);
            }
        }
        let p = b.finish();
        Box::pin(async move { Ok(p) })
    }
}

/// A fetch sink over a map: every committed pack is re-verified.
#[derive(Default)]
pub struct MapSink {
    pub have: Mutex<HashMap<ObjectKey, Vec<u8>>>,
    pub max_pack: AtomicU64,
    pub commits: AtomicU64,
    /// Keep only keys (memory test).
    pub discard: bool,
}

impl PackSink for MapSink {
    fn missing(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Vec<ObjectKey>, String>> {
        let h = self.have.lock().unwrap();
        let m: Vec<ObjectKey> = keys.into_iter().filter(|k| !h.contains_key(k)).collect();
        Box::pin(async move { Ok(m) })
    }

    fn commit_pack(&self, pack: Vec<u8>) -> BoxFuture<'static, Result<(), String>> {
        self.max_pack
            .fetch_max(pack.len() as u64, Ordering::Relaxed);
        self.commits.fetch_add(1, Ordering::Relaxed);
        let res = (|| {
            let recs = cas::split_records(&pack)?;
            let mut h = self.have.lock().unwrap();
            for r in recs {
                let k = cas::record_key(r).ok_or("bad record")?;
                cas::verify_record(r, &k)?;
                h.insert(k, if self.discard { Vec::new() } else { r.to_vec() });
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }
}
