//! Bandwidth token buckets (`docs/m5-design.md` §3.4 "Transfer
//! back-pressure", `docs/m6-design.md` §8.3): `remote-upload-bandwidth`, one
//! bucket for everything home sends to its machines, and `peer-bandwidth`,
//! one bucket per peer node for what this daemon sends to and receives from
//! it.
//!
//! A bucket holds up to one second of bytes (at least [`MIN_BURST`]). Bytes
//! are charged after they moved, so a transfer may overdraw the bucket by
//! one buffer; the next read or write on any stream sharing it then waits
//! until the debt is repaid. [`Throttled`] applies a bucket to any
//! `AsyncRead`/`AsyncWrite`.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

/// The smallest burst: a bucket's capacity is one second of its rate, but
/// at least this many bytes, so slow limits still move whole buffers.
pub const MIN_BURST: f64 = 64.0 * 1024.0;

/// A token bucket of `rate` bytes per second.
#[derive(Debug)]
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    st: Mutex<(f64, Instant)>,
}

impl TokenBucket {
    /// A bucket of `rate` bytes per second, full; `None` for 0 (unlimited).
    pub fn new(rate: u64) -> Option<Arc<Self>> {
        if rate == 0 {
            return None;
        }
        let rate = rate as f64;
        let burst = rate.max(MIN_BURST);
        Some(Arc::new(Self {
            rate,
            burst,
            st: Mutex::new((burst, Instant::now())),
        }))
    }

    /// Bytes per second.
    pub fn rate(&self) -> u64 {
        self.rate as u64
    }

    fn refill(&self, st: &mut (f64, Instant), now: Instant) {
        let dt = now.saturating_duration_since(st.1).as_secs_f64();
        st.0 = (st.0 + dt * self.rate).min(self.burst);
        st.1 = now;
    }

    /// Charge `n` bytes that moved.
    pub fn charge(&self, n: usize) {
        let mut st = self.st.lock();
        self.refill(&mut st, Instant::now());
        st.0 -= n as f64;
    }

    /// How long until the bucket is out of debt (zero if it is not).
    pub fn delay(&self) -> Duration {
        let mut st = self.st.lock();
        self.refill(&mut st, Instant::now());
        if st.0 >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-st.0 / self.rate)
        }
    }
}

/// A stream whose reads and writes are charged to `bucket` (unlimited
/// without one).
pub struct Throttled<S> {
    inner: S,
    bucket: Option<Arc<TokenBucket>>,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl<S> std::fmt::Debug for Throttled<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Throttled")
            .field("bucket", &self.bucket)
            .finish_non_exhaustive()
    }
}

impl<S> Throttled<S> {
    pub fn new(inner: S, bucket: Option<Arc<TokenBucket>>) -> Self {
        Self {
            inner,
            bucket,
            sleep: None,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Ready once the bucket is out of debt.
    fn poll_budget(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(b) = &self.bucket else {
            return Poll::Ready(());
        };
        loop {
            if let Some(s) = &mut self.sleep {
                if s.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.sleep = None;
            }
            let d = b.delay();
            if d.is_zero() {
                return Poll::Ready(());
            }
            self.sleep = Some(Box::pin(tokio::time::sleep(d)));
        }
    }

    fn charge(&self, n: usize) {
        if let Some(b) = &self.bucket {
            b.charge(n);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Throttled<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.poll_budget(cx).is_pending() {
            return Poll::Pending;
        }
        let before = buf.filled().len();
        let r = Pin::new(&mut me.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            me.charge(buf.filled().len() - before);
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Throttled<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if me.poll_budget(cx).is_pending() {
            return Poll::Pending;
        }
        let r = Pin::new(&mut me.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &r {
            me.charge(*n);
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// A bucket shared by several holders (`remote-upload-bandwidth`: every
/// machine's connections), compared by identity.
#[derive(Debug, Clone, Default)]
pub struct SharedBucket(pub Option<Arc<TokenBucket>>);

impl SharedBucket {
    /// A bucket of `rate` bytes per second (0: unlimited).
    pub fn new(rate: u64) -> Self {
        Self(TokenBucket::new(rate))
    }
}

impl PartialEq for SharedBucket {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for SharedBucket {}

/// A peer's buckets: `(to the peer, from the peer)`.
pub type BucketPair = (Arc<TokenBucket>, Arc<TokenBucket>);

/// Per-peer buckets (`peer-bandwidth`): one for each direction per node,
/// shared by all of the node's sessions.
#[derive(Debug, Default)]
pub struct PeerBuckets {
    rate: Mutex<u64>,
    nodes: Mutex<std::collections::HashMap<String, BucketPair>>,
}

impl PeerBuckets {
    pub fn new(rate: u64) -> Self {
        Self {
            rate: Mutex::new(rate),
            nodes: Mutex::default(),
        }
    }

    /// The `(to the peer, from the peer)` buckets of `node`; `None` when
    /// unlimited.
    pub fn of(&self, node: &str) -> Option<BucketPair> {
        let rate = *self.rate.lock();
        let mut nodes = self.nodes.lock();
        if let Some((tx, rx)) = nodes.get(node)
            && tx.rate() == rate
        {
            return Some((Arc::clone(tx), Arc::clone(rx)));
        }
        let (tx, rx) = (TokenBucket::new(rate)?, TokenBucket::new(rate)?);
        // Forget nodes not seen for a while rather than grow forever.
        if nodes.len() >= 4096 {
            nodes.retain(|_, (t, _)| Arc::strong_count(t) > 1);
        }
        nodes.insert(node.to_owned(), (Arc::clone(&tx), Arc::clone(&rx)));
        Some((tx, rx))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn zero_is_unlimited() {
        assert!(TokenBucket::new(0).is_none());
        assert!(PeerBuckets::new(0).of("a").is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn writes_are_paced_at_the_rate() {
        // 1 MiB/s: the first MiB is the burst, the next 3 MiB take 3 s.
        let b = TokenBucket::new(1 << 20);
        let mut w = Throttled::new(tokio::io::sink(), b);
        let chunk = vec![0u8; 64 << 10];
        let t0 = Instant::now();
        for _ in 0..64 {
            w.write_all(&chunk).await.unwrap();
        }
        let took = t0.elapsed().as_secs_f64();
        assert!((2.9..3.2).contains(&took), "{took}");
    }

    #[tokio::test(start_paused = true)]
    async fn streams_share_a_bucket() {
        let b = TokenBucket::new(1 << 20);
        let mut r1 = Throttled::new(tokio::io::repeat(1), b.clone());
        let mut r2 = Throttled::new(tokio::io::repeat(2), b);
        let mut buf = vec![0u8; 64 << 10];
        let t0 = Instant::now();
        for _ in 0..32 {
            r1.read_exact(&mut buf).await.unwrap();
            r2.read_exact(&mut buf).await.unwrap();
        }
        // 4 MiB through one 1 MiB/s bucket.
        let took = t0.elapsed().as_secs_f64();
        assert!((2.9..3.2).contains(&took), "{took}");
    }

    #[test]
    fn peers_get_their_own_buckets() {
        let p = PeerBuckets::new(1000);
        let (a1, _) = p.of("a").unwrap();
        let (a2, _) = p.of("a").unwrap();
        let (b, _) = p.of("b").unwrap();
        assert!(Arc::ptr_eq(&a1, &a2));
        assert!(!Arc::ptr_eq(&a1, &b));
        assert_eq!(a1.rate(), 1000);
    }
}
