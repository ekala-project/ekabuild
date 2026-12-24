//! HTTP(S) file transfer for binary caches, on `reqwest`.
//!
//! Mirrors the behaviour of upstream `nix:src/libstore/filetransfer.cc`
//! that a binary-cache client can observe:
//!
//! - **Error classes** (`classifyError`): 401/407 unauthorized, 403
//!   forbidden, 404/410 not found, 408/429 transient, 501/505/511 and other
//!   4xx fatal, everything else (most 5xx, connection and body errors)
//!   transient. Timeouts (`CURLE_OPERATION_TIMEDOUT`: connect timeout and
//!   stalled transfers) are **not** retried.
//! - **Retries** (`maybeRetry`, `computeRetryDelayMs`): only transient
//!   errors, up to `filetransfer-retry-attempts` (alias `download-attempts`)
//!   attempts in total, with exponential backoff from
//!   `filetransfer-retry-delay` (or `…-rate-limited` after 429/503) capped
//!   at `filetransfer-retry-max-delay`, full jitter, and `Retry-After`
//!   (seconds form) as a floor.
//! - **Timeouts:** `connect-timeout` covers connecting only, so time spent
//!   waiting for a connection slot is not counted (cf. NixOS/nix#16961);
//!   `stalled-download-timeout` aborts when no data (or no response) has
//!   arrived for that long (`CURLOPT_LOW_SPEED_TIME` with a 1 byte/s limit).
//! - **Concurrency:** at most `http-connections` requests in flight per
//!   [`Transfer`] (`CURLMOPT_MAX_TOTAL_CONNECTIONS`; 0 is unlimited).
//! - **Resume:** a streamed download that fails after delivering bytes is
//!   retried with `Range: bytes=<n>-`; if the server ignores the range, the
//!   first `n` bytes of the new response are discarded (as DetNix does).
//!   Upstream only resumes when the server advertised `Accept-Ranges`.
//! - **Content-Encoding:** small files (narinfo, `nix-cache-info`) are
//!   requested with `Accept-Encoding: br, gzip, zstd` and decoded (upstream
//!   2.32 serves compressed narinfo); NARs are requested as `identity`.

use std::fmt::Write as _;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use reqwest::{Client, StatusCode, Url, header};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tracing::warn;

use crate::compression::{Compression, decompress_bounded};

/// File-transfer settings (`FileTransferSettings`), with upstream defaults.
#[derive(Debug, Clone)]
pub struct TransferSettings {
    /// `connect-timeout` (default 15 s); zero means no limit.
    pub connect_timeout: Duration,
    /// `stalled-download-timeout` (default 300 s).
    pub stalled_download_timeout: Duration,
    /// `filetransfer-retry-attempts` / `download-attempts` (default 5):
    /// total attempts, not retries.
    pub attempts: u32,
    /// `filetransfer-retry-delay` (default 100 ms).
    pub retry_delay: Duration,
    /// `filetransfer-retry-delay-rate-limited` (default 5 s), after 429/503.
    pub retry_delay_rate_limited: Duration,
    /// `filetransfer-retry-max-delay` (default 60 s).
    pub retry_max_delay: Duration,
    /// `filetransfer-retry-jitter` (default true).
    pub retry_jitter: bool,
    /// `http-connections` (default 25); 0 means no limit.
    pub http_connections: usize,
    /// `User-Agent` header.
    pub user_agent: String,
}

impl Default for TransferSettings {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(15),
            stalled_download_timeout: Duration::from_secs(300),
            attempts: 5,
            retry_delay: Duration::from_millis(100),
            retry_delay_rate_limited: Duration::from_millis(5000),
            retry_max_delay: Duration::from_millis(60_000),
            retry_jitter: true,
            http_connections: 25,
            user_agent: concat!("ekabuild/", env!("CARGO_PKG_VERSION")).to_owned(),
        }
    }
}

/// Per-substituter overrides of the retry settings (store URL parameters
/// `retry-attempts`, `retry-delay`, `retry-delay-rate-limited`,
/// `retry-max-delay`; delays in milliseconds).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetryOverrides {
    pub attempts: Option<u32>,
    pub delay: Option<Duration>,
    pub delay_rate_limited: Option<Duration>,
    pub max_delay: Option<Duration>,
}

/// Class of a transfer failure (`FileTransfer::Error`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferErrorKind {
    /// 404/410.
    NotFound,
    /// 403 (S3 answers this for missing keys in unlistable buckets).
    Forbidden,
    /// 401/407: never treated as "missing".
    Unauthorized,
    /// Worth retrying.
    Transient,
    /// Not worth retrying.
    Misc,
    /// Connect timeout or stalled transfer; not retried.
    TimedOut,
    /// The consumer went away.
    Cancelled,
}

/// A failed transfer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct TransferError {
    pub kind: TransferErrorKind,
    pub url: String,
    /// The HTTP status, if a response arrived.
    pub status: Option<u16>,
    pub message: String,
}

impl TransferError {
    pub(crate) fn new(kind: TransferErrorKind, url: impl Into<String>, message: String) -> Self {
        Self {
            kind,
            url: url.into(),
            status: None,
            message,
        }
    }

    /// 404/410, or 403 which binary caches treat the same way.
    pub fn is_missing(&self) -> bool {
        matches!(
            self.kind,
            TransferErrorKind::NotFound | TransferErrorKind::Forbidden
        )
    }
}

/// `classifyError` for an HTTP status.
pub fn classify_status(status: u16) -> TransferErrorKind {
    use TransferErrorKind::*;
    match status {
        401 | 407 => Unauthorized,
        403 => Forbidden,
        404 | 410 => NotFound,
        408 | 429 => Transient,
        501 | 505 | 511 => Misc,
        400..=499 => Misc,
        _ => Transient,
    }
}

/// `successfulStatuses`.
fn is_success(status: StatusCode) -> bool {
    matches!(status.as_u16(), 200 | 201 | 204 | 206 | 304)
}

/// `clampedExponential`: `base * 2^(attempt-1)`, capped at `ceil`.
fn clamped_exponential(base: u64, attempt: u32, ceil: u64) -> u64 {
    let shift = attempt.saturating_sub(1).min(31);
    base.saturating_mul(1u64 << shift).min(ceil)
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(c) = src {
        let _ = write!(s, ": {c}");
        src = c.source();
    }
    s
}

/// A failure plus what the retry logic needs to know.
struct Failure {
    err: TransferError,
    retry_after: Option<Duration>,
}

impl From<TransferError> for Failure {
    fn from(err: TransferError) -> Self {
        Self {
            err,
            retry_after: None,
        }
    }
}

/// An HTTP client shared by all HTTP binary caches.
#[derive(Debug)]
pub struct Transfer {
    client: Client,
    settings: TransferSettings,
    slots: Option<Arc<Semaphore>>,
    rng: Mutex<u64>,
}

impl Transfer {
    /// A client with `settings`.
    pub fn new(settings: TransferSettings) -> Result<Self, TransferError> {
        let mut b = Client::builder()
            .user_agent(settings.user_agent.clone())
            .tcp_keepalive(Duration::from_secs(60));
        if !settings.connect_timeout.is_zero() {
            b = b.connect_timeout(settings.connect_timeout);
        }
        let client = b.build().map_err(|e| {
            TransferError::new(
                TransferErrorKind::Misc,
                "",
                format!("cannot create HTTP client: {}", error_chain(&e)),
            )
        })?;
        let seed = {
            use std::hash::{BuildHasher, Hasher};
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u64(0x9e37_79b9_7f4a_7c15);
            h.finish() | 1
        };
        Ok(Self {
            client,
            slots: (settings.http_connections > 0)
                .then(|| Arc::new(Semaphore::new(settings.http_connections))),
            settings,
            rng: Mutex::new(seed),
        })
    }

    /// The settings in use.
    pub fn settings(&self) -> &TransferSettings {
        &self.settings
    }

    async fn slot(&self) -> Option<OwnedSemaphorePermit> {
        match &self.slots {
            Some(s) => s.clone().acquire_owned().await.ok(),
            None => None,
        }
    }

    fn random_below(&self, n: u64) -> u64 {
        // xorshift64*; jitter doesn't need more.
        let mut x = self.rng.lock();
        *x ^= *x >> 12;
        *x ^= *x << 25;
        *x ^= *x >> 27;
        let r = x.wrapping_mul(0x2545_f491_4f6c_dd1d);
        if n == 0 { 0 } else { r % (n + 1) }
    }

    /// `computeRetryDelayMs`.
    fn retry_delay(
        &self,
        o: &RetryOverrides,
        attempt: u32,
        status: Option<u16>,
        retry_after: Option<Duration>,
    ) -> Duration {
        let base = if matches!(status, Some(429 | 503)) {
            o.delay_rate_limited
                .unwrap_or(self.settings.retry_delay_rate_limited)
        } else {
            o.delay.unwrap_or(self.settings.retry_delay)
        };
        let ceil = o.max_delay.unwrap_or(self.settings.retry_max_delay);
        let backoff =
            clamped_exponential(base.as_millis() as u64, attempt, ceil.as_millis() as u64);
        let floor = retry_after.map_or(0, |d| d.as_millis() as u64);
        let ms = if self.settings.retry_jitter {
            floor + self.random_below(backoff)
        } else {
            floor.max(backoff)
        };
        Duration::from_millis(ms)
    }

    fn attempts(&self, o: &RetryOverrides) -> u32 {
        o.attempts.unwrap_or(self.settings.attempts).max(1)
    }

    fn classify(&self, url: &Url, e: &reqwest::Error) -> TransferError {
        let kind = if e.is_timeout() {
            TransferErrorKind::TimedOut
        } else if e.is_builder() || e.is_redirect() {
            TransferErrorKind::Misc
        } else {
            TransferErrorKind::Transient
        };
        TransferError::new(
            kind,
            url.as_str(),
            format!("unable to download '{url}': {}", error_chain(e)),
        )
    }

    fn stalled(&self, url: &Url) -> TransferError {
        TransferError::new(
            TransferErrorKind::TimedOut,
            url.as_str(),
            format!(
                "unable to download '{url}': operation too slow, no data received for {} s",
                self.settings.stalled_download_timeout.as_secs_f32()
            ),
        )
    }

    async fn send(
        &self,
        url: &Url,
        req: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, Failure> {
        let resp =
            match tokio::time::timeout(self.settings.stalled_download_timeout, req.send()).await {
                Err(_) => return Err(self.stalled(url).into()),
                Ok(Err(e)) => return Err(self.classify(url, &e).into()),
                Ok(Ok(r)) => r,
            };
        let status = resp.status();
        if is_success(status) {
            return Ok(resp);
        }
        let retry_after = resp
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        Err(Failure {
            err: TransferError {
                kind: classify_status(status.as_u16()),
                url: url.to_string(),
                status: Some(status.as_u16()),
                message: format!("unable to download '{url}': HTTP error {}", status.as_u16()),
            },
            retry_after,
        })
    }

    async fn next_chunk(
        &self,
        url: &Url,
        resp: &mut reqwest::Response,
    ) -> Result<Option<Bytes>, TransferError> {
        match tokio::time::timeout(self.settings.stalled_download_timeout, resp.chunk()).await {
            Err(_) => Err(self.stalled(url)),
            Ok(Err(e)) => Err(self.classify(url, &e)),
            Ok(Ok(c)) => Ok(c),
        }
    }

    /// Run `once` until it succeeds, fails non-transiently, runs out of
    /// attempts, or `may_retry` says no (the consumer is gone).
    async fn retrying<T, F, Fut>(
        &self,
        o: &RetryOverrides,
        may_retry: impl Fn() -> bool,
        mut once: F,
    ) -> Result<T, TransferError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, Failure>>,
    {
        let attempts = self.attempts(o);
        let mut attempt = 0;
        loop {
            attempt += 1;
            match once().await {
                Ok(v) => return Ok(v),
                Err(f) => {
                    if f.err.kind != TransferErrorKind::Transient
                        || attempt >= attempts
                        || !may_retry()
                    {
                        return Err(f.err);
                    }
                    let delay = self.retry_delay(o, attempt, f.err.status, f.retry_after);
                    warn!(
                        "{}; retrying in {} ms (attempt {attempt}/{attempts})",
                        f.err,
                        delay.as_millis()
                    );
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }

    /// GET a small file (at most `max_size` bytes, before and after
    /// `Content-Encoding` decoding) into memory. Missing files are an error
    /// of kind [`TransferErrorKind::NotFound`]/[`Forbidden`](TransferErrorKind::Forbidden).
    pub async fn get(
        &self,
        url: &Url,
        o: &RetryOverrides,
        max_size: u64,
    ) -> Result<Vec<u8>, TransferError> {
        self.retrying(o, || true, || self.get_once(url, max_size))
            .await
    }

    async fn get_once(&self, url: &Url, max_size: u64) -> Result<Vec<u8>, Failure> {
        let _slot = self.slot().await;
        let req = self
            .client
            .get(url.clone())
            .header(header::ACCEPT_ENCODING, "br, gzip, zstd");
        let mut resp = self.send(url, req).await?;
        let encoding = match resp.headers().get(header::CONTENT_ENCODING) {
            None => Compression::None,
            Some(v) => v
                .to_str()
                .ok()
                .and_then(Compression::from_content_encoding)
                .ok_or_else(|| {
                    TransferError::new(
                        TransferErrorKind::Misc,
                        url.as_str(),
                        format!("unable to download '{url}': unsupported Content-Encoding {v:?}"),
                    )
                })?,
        };
        let mut body = Vec::new();
        while let Some(c) = self.next_chunk(url, &mut resp).await? {
            body.extend_from_slice(&c);
            if body.len() as u64 > max_size {
                return Err(TransferError::new(
                    TransferErrorKind::Misc,
                    url.as_str(),
                    format!("unable to download '{url}': file is larger than {max_size} bytes"),
                )
                .into());
            }
        }
        if encoding == Compression::None {
            return Ok(body);
        }
        decompress_bounded(encoding, &body, max_size).map_err(|e| {
            TransferError::new(
                TransferErrorKind::Misc,
                url.as_str(),
                format!("unable to download '{url}': bad {encoding} Content-Encoding: {e}"),
            )
            .into()
        })
    }

    /// Stream `url` into `tx`, retrying and resuming as described in the
    /// [module docs](self). Returns the number of bytes delivered.
    pub async fn stream(
        &self,
        url: &Url,
        o: &RetryOverrides,
        tx: &mpsc::Sender<io::Result<Bytes>>,
    ) -> Result<u64, TransferError> {
        let written = Mutex::new(0u64);
        self.retrying(
            o,
            || !tx.is_closed(),
            || self.stream_once(url, &written, tx),
        )
        .await?;
        Ok(*written.lock())
    }

    async fn stream_once(
        &self,
        url: &Url,
        written: &Mutex<u64>,
        tx: &mpsc::Sender<io::Result<Bytes>>,
    ) -> Result<(), Failure> {
        let _slot = self.slot().await;
        let offset = *written.lock();
        let mut req = self
            .client
            .get(url.clone())
            .header(header::ACCEPT_ENCODING, "identity");
        if offset > 0 {
            req = req.header(header::RANGE, format!("bytes={offset}-"));
        }
        let mut resp = self.send(url, req).await?;
        if let Some(ce) = resp.headers().get(header::CONTENT_ENCODING)
            && Compression::from_content_encoding(ce.to_str().unwrap_or("?"))
                != Some(Compression::None)
        {
            return Err(TransferError::new(
                TransferErrorKind::Misc,
                url.as_str(),
                format!("unable to download '{url}': unexpected Content-Encoding {ce:?}"),
            )
            .into());
        }
        let mut skip = offset;
        if resp.status() == StatusCode::PARTIAL_CONTENT {
            let start = resp
                .headers()
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("bytes "))
                .and_then(|v| v.split('-').next())
                .and_then(|v| v.parse::<u64>().ok());
            if start != Some(offset) {
                return Err(TransferError::new(
                    TransferErrorKind::Misc,
                    url.as_str(),
                    format!("unable to download '{url}': bad Content-Range in resumed transfer"),
                )
                .into());
            }
            skip = 0;
        }
        while let Some(mut c) = self.next_chunk(url, &mut resp).await? {
            if skip > 0 {
                let n = (skip as usize).min(c.len());
                c = c.slice(n..);
                skip -= n as u64;
            }
            if c.is_empty() {
                continue;
            }
            let n = c.len() as u64;
            if tx.send(Ok(c)).await.is_err() {
                return Err(TransferError::new(
                    TransferErrorKind::Cancelled,
                    url.as_str(),
                    format!("download of '{url}' was cancelled"),
                )
                .into());
            }
            *written.lock() += n;
        }
        if skip > 0 {
            return Err(TransferError::new(
                TransferErrorKind::Transient,
                url.as_str(),
                format!("unable to download '{url}': restarted transfer is shorter than before"),
            )
            .into());
        }
        Ok(())
    }
}

/// The answer to [`Transfer::get_range`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeBody {
    /// `206` with exactly the requested range (checked against
    /// `Content-Range`).
    Partial(Bytes),
    /// `200`: the server ignored `Range` and sent the whole file, which was
    /// at most the `max_full` bytes the caller accepts.
    Full(Bytes),
    /// `200` with a body larger than `max_full`; the body was not read.
    Unranged,
}

/// Parse `Content-Range: bytes <first>-<last>/<total|*>`.
fn parse_content_range(v: &str) -> Option<(u64, u64)> {
    let rest = v.trim().strip_prefix("bytes ")?;
    let (range, _total) = rest.split_once('/')?;
    let (a, b) = range.split_once('-')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    if !digits(a) || !digits(b) {
        return None;
    }
    Some((a.parse().ok()?, b.parse().ok()?))
}

impl Transfer {
    /// GET `len` bytes of `url` from `start` with a single `Range` request
    /// (the ekacas pack fetch of `docs/m4-design.md` §2.4), retrying like
    /// [`Transfer::get`]. A `206` must carry exactly the requested
    /// `Content-Range` and length; a `200` is accepted only if its body is at
    /// most `max_full` bytes ([`RangeBody::Unranged`] otherwise). A
    /// `Content-Encoding` other than identity is an error.
    pub async fn get_range(
        &self,
        url: &Url,
        o: &RetryOverrides,
        start: u64,
        len: u64,
        max_full: u64,
    ) -> Result<RangeBody, TransferError> {
        self.retrying(
            o,
            || true,
            || self.get_range_once(url, start, len, max_full),
        )
        .await
    }

    async fn get_range_once(
        &self,
        url: &Url,
        start: u64,
        len: u64,
        max_full: u64,
    ) -> Result<RangeBody, Failure> {
        let misc = |m: &str| -> Failure {
            TransferError::new(
                TransferErrorKind::Misc,
                url.as_str(),
                format!("unable to download '{url}': {m}"),
            )
            .into()
        };
        if len == 0 {
            return Err(misc("empty range requested"));
        }
        let last = start
            .checked_add(len - 1)
            .ok_or_else(|| misc("range overflows"))?;
        let _slot = self.slot().await;
        let req = self
            .client
            .get(url.clone())
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::RANGE, format!("bytes={start}-{last}"));
        let mut resp = self.send(url, req).await?;
        if let Some(ce) = resp.headers().get(header::CONTENT_ENCODING)
            && Compression::from_content_encoding(ce.to_str().unwrap_or("?"))
                != Some(Compression::None)
        {
            return Err(misc(&format!("unexpected Content-Encoding {ce:?}")));
        }
        let (cap, partial) = match resp.status() {
            StatusCode::PARTIAL_CONTENT => {
                let cr = resp
                    .headers()
                    .get(header::CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_range);
                if cr != Some((start, last)) {
                    return Err(misc("Content-Range does not match the requested range"));
                }
                (len, true)
            }
            StatusCode::OK => {
                if resp.content_length().is_some_and(|l| l > max_full) {
                    return Ok(RangeBody::Unranged);
                }
                (max_full, false)
            }
            s => return Err(misc(&format!("unexpected HTTP status {}", s.as_u16()))),
        };
        let mut body = Vec::new();
        while let Some(c) = self.next_chunk(url, &mut resp).await? {
            if (body.len() + c.len()) as u64 > cap {
                if partial {
                    return Err(misc("range response is longer than requested"));
                }
                return Ok(RangeBody::Unranged);
            }
            body.extend_from_slice(&c);
        }
        if partial {
            if body.len() as u64 != len {
                return Err(TransferError::new(
                    TransferErrorKind::Transient,
                    url.as_str(),
                    format!("unable to download '{url}': range response is truncated"),
                )
                .into());
            }
            Ok(RangeBody::Partial(Bytes::from(body)))
        } else {
            Ok(RangeBody::Full(Bytes::from(body)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        use TransferErrorKind::*;
        for (s, k) in [
            (401, Unauthorized),
            (407, Unauthorized),
            (403, Forbidden),
            (404, NotFound),
            (410, NotFound),
            (408, Transient),
            (429, Transient),
            (400, Misc),
            (418, Misc),
            (501, Misc),
            (505, Misc),
            (511, Misc),
            (500, Transient),
            (502, Transient),
            (503, Transient),
        ] {
            assert_eq!(classify_status(s), k, "{s}");
        }
    }

    #[test]
    fn content_range() {
        assert_eq!(parse_content_range("bytes 0-9/100"), Some((0, 9)));
        assert_eq!(parse_content_range("bytes 5-5/*"), Some((5, 5)));
        for bad in [
            "bytes 0-9",
            "bytes -9/10",
            "bytes 0-/10",
            "items 0-9/10",
            "bytes +1-2/3",
        ] {
            assert_eq!(parse_content_range(bad), None, "{bad}");
        }
    }

    #[test]
    fn backoff() {
        assert_eq!(clamped_exponential(100, 0, 60_000), 100);
        assert_eq!(clamped_exponential(100, 1, 60_000), 100);
        assert_eq!(clamped_exponential(100, 3, 60_000), 400);
        assert_eq!(clamped_exponential(100, 40, 60_000), 60_000);
        let t = Transfer::new(TransferSettings {
            retry_jitter: false,
            ..Default::default()
        })
        .unwrap();
        let o = RetryOverrides::default();
        assert_eq!(
            t.retry_delay(&o, 2, Some(500), None),
            Duration::from_millis(200)
        );
        assert_eq!(
            t.retry_delay(&o, 1, Some(429), None),
            Duration::from_millis(5000)
        );
        assert_eq!(
            t.retry_delay(&o, 1, Some(500), Some(Duration::from_secs(2))),
            Duration::from_millis(2000)
        );
        let t = Transfer::new(TransferSettings::default()).unwrap();
        for _ in 0..100 {
            let d = t.retry_delay(&o, 3, None, Some(Duration::from_millis(50)));
            assert!(d >= Duration::from_millis(50) && d <= Duration::from_millis(450));
        }
    }
}
