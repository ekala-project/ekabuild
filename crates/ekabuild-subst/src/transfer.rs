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
//! - **netrc** (`netrc-file`, default `$NIX_CONF_DIR/netrc`): as curl's
//!   `CURLOPT_NETRC_FILE` with `CURL_NETRC_OPTIONAL`, the file is read for
//!   every request and the matching `machine` (else `default`) entry's
//!   credentials are sent as basic auth, over HTTP and HTTPS alike, unless
//!   the URL has its own user; a missing or unreadable file means no
//!   credentials. A redirect to another host drops them (reqwest strips
//!   `Authorization` across origins, as curl does without
//!   `CURLOPT_UNRESTRICTED_AUTH`).
//! - **TLS roots** (`ssl-cert-file`, [`ssl_cert_file`]): when set, exactly
//!   the certificates of that file (`CURLOPT_CAINFO`; an unreadable file
//!   leaves no roots, so HTTPS fails as curl's does); unset, the native
//!   roots (curl's built-in default).
//! - **Client certificates**: the `tls-certificate` and `tls-private-key`
//!   parameters of an HTTP binary cache
//!   (`nix:src/libstore/include/nix/store/http-binary-cache-store.hh`;
//!   `CURLOPT_SSLCERT`/`CURLOPT_SSLKEY`, PEM). A certificate file may hold
//!   the key too, as with curl.
//! - **S3** (`s3://` caches, [`crate::s3`]): an error response with status
//!   400, 403, 500 or 503 whose S3 `<Error><Code>` is a throttling or
//!   transient one (`SlowDown`, `RequestTimeTooSkewed`, …) is retried,
//!   whatever the status, as upstream (for every URL). Requests of an S3
//!   cache ([`RetryOverrides::s3`]) are signed with SigV4 when credentials
//!   resolve (then netrc is not used), else sent anonymously.
//! - **Proxies** ([`ProxyEnv`]): from the daemon's environment as libcurl
//!   reads it: `http_proxy` (lower case only) for `http://`, `https_proxy`
//!   or `HTTPS_PROXY` for `https://`, else `all_proxy`/`ALL_PROXY`, minus
//!   the hosts in `no_proxy`/`NO_PROXY`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use reqwest::{Client, StatusCode, Url, header};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tracing::warn;

use crate::activity::TransferProgress;
use crate::compression::{Compression, decompress_bounded};
use crate::s3::{CredentialProvider, S3Signing, sigv4};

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
    /// `User-Agent` header, with `user-agent-suffix` appended after a
    /// space (`nix:src/libstore/filetransfer.cc`).
    pub user_agent: String,
    /// `download-speed` in KiB/s (default 0: unlimited), per transfer as
    /// curl's `CURLOPT_MAX_RECV_SPEED_LARGE` (`nix:src/libstore/filetransfer.cc`).
    pub download_speed: u64,
    /// `netrc-file` (upstream default `$NIX_CONF_DIR/netrc`); `None`: no
    /// netrc.
    pub netrc_file: Option<PathBuf>,
    /// `ssl-cert-file`, resolved by [`ssl_cert_file`]; `None`: the native
    /// roots.
    pub ca_file: Option<PathBuf>,
    /// Proxies, as libcurl reads them from the environment.
    pub proxies: ProxyEnv,
    /// AWS credentials for `s3://` caches; `None`: the daemon's chain
    /// ([`CredentialProvider::global`]).
    pub aws: Option<Arc<CredentialProvider>>,
    /// `http2` (default true): `false` restricts transfers to HTTP/1.1,
    /// as upstream sets `CURLOPT_HTTP_VERSION` to `CURL_HTTP_VERSION_1_1`
    /// (`nix:src/libstore/filetransfer.cc`).
    pub http2: bool,
}

impl TransferSettings {
    /// What distinguishes the HTTP client and the transfer behaviour of
    /// these settings from another's (everything but the proxies and
    /// credentials, which come from the daemon's environment): sessions
    /// whose overrides differ get their own [`Transfer`].
    pub fn fingerprint(&self) -> String {
        format!(
            "{:?}|{:?}|{}|{:?}|{:?}|{:?}|{}|{}|{:?}|{}|{:?}|{:?}|{}",
            self.connect_timeout,
            self.stalled_download_timeout,
            self.attempts,
            self.retry_delay,
            self.retry_delay_rate_limited,
            self.retry_max_delay,
            self.retry_jitter,
            self.http_connections,
            self.user_agent,
            self.download_speed,
            self.netrc_file,
            self.ca_file,
            self.http2,
        )
    }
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
            download_speed: 0,
            netrc_file: None,
            ca_file: None,
            proxies: ProxyEnv::default(),
            aws: None,
            http2: true,
        }
    }
}

/// Per-substituter transfer parameters (store URL parameters
/// `retry-attempts`, `retry-delay`, `retry-delay-rate-limited`,
/// `retry-max-delay`, delays in milliseconds; and the client certificate).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetryOverrides {
    pub attempts: Option<u32>,
    pub delay: Option<Duration>,
    pub delay_rate_limited: Option<Duration>,
    pub max_delay: Option<Duration>,
    /// `tls-certificate`/`tls-private-key`.
    pub client_cert: ClientCert,
    /// An `s3://` cache: its objects are signed (SigV4).
    pub s3: Option<S3Signing>,
}

/// A TLS client certificate (`tls-certificate`, `tls-private-key`; PEM).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ClientCert {
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
}

impl ClientCert {
    fn is_set(&self) -> bool {
        self.cert.is_some()
    }

    /// The PEM for [`reqwest::Identity::from_pem`]: the certificate file,
    /// then the key file if it is another one.
    fn pem(&self) -> Result<Vec<u8>, String> {
        let read = |f: &Path| {
            std::fs::read(f).map_err(|e| {
                format!(
                    "Problem with the local SSL certificate (58): '{}': {e}",
                    f.display()
                )
            })
        };
        let mut pem = Vec::new();
        if let Some(c) = &self.cert {
            pem = read(c)?;
            pem.push(b'\n');
        }
        if let Some(k) = self.key.as_ref().filter(|k| Some(*k) != self.cert.as_ref()) {
            pem.extend(read(k)?);
        }
        Ok(pem)
    }
}

/// `ssl-cert-file` as upstream resolves it (`FileTransferSettings`,
/// `nix:src/libstore/filetransfer.cc`): the setting if it was set (empty:
/// none), else a non-empty `NIX_SSL_CERT_FILE`, else a non-empty
/// `SSL_CERT_FILE`, else the first accessible of
/// `/etc/ssl/certs/ca-certificates.crt` and
/// `/nix/var/nix/profiles/default/etc/ssl/certs/ca-bundle.crt`
/// (`getDefaultSSLCertFile`). `CURL_CA_BUNDLE` is not read: libcurl
/// ignores it (only the `curl` tool reads it).
pub fn ssl_cert_file(
    setting: Option<&str>,
    env: impl Fn(&str) -> Option<String>,
) -> Option<PathBuf> {
    if let Some(v) = setting {
        let v = v.trim();
        return (!v.is_empty()).then(|| PathBuf::from(v));
    }
    ["NIX_SSL_CERT_FILE", "SSL_CERT_FILE"]
        .into_iter()
        .find_map(|k| env(k).filter(|v| !v.is_empty()))
        .map(PathBuf::from)
        .or_else(|| {
            [
                "/etc/ssl/certs/ca-certificates.crt",
                "/nix/var/nix/profiles/default/etc/ssl/certs/ca-bundle.crt",
            ]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| std::fs::metadata(p).is_ok())
        })
}

/// The proxy variables libcurl reads (`curl_proxy` in curl's
/// `lib/url.c`: `<scheme>_proxy`, upper case too except for `http`,
/// lower case first; then `all_proxy`/`ALL_PROXY`; `no_proxy`/`NO_PROXY`).
/// Empty values count as unset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyEnv {
    pub http: Option<String>,
    pub https: Option<String>,
    pub all: Option<String>,
    pub no: Option<String>,
}

impl ProxyEnv {
    /// From `env` (e.g. `|k| std::env::var(k).ok()`).
    pub fn from_vars(env: impl Fn(&str) -> Option<String>) -> Self {
        let first = |names: &[&str]| {
            names
                .iter()
                .find_map(|n| env(n).filter(|v| !v.trim().is_empty()))
        };
        Self {
            http: first(&["http_proxy"]),
            https: first(&["https_proxy", "HTTPS_PROXY"]),
            all: first(&["all_proxy", "ALL_PROXY"]),
            no: first(&["no_proxy", "NO_PROXY"]),
        }
    }

    /// From this process's environment.
    pub fn from_env() -> Self {
        Self::from_vars(|k| std::env::var(k).ok())
    }

    /// Configure `b` with exactly these proxies (reqwest's own environment
    /// lookup, which also reads `HTTP_PROXY`, is turned off).
    pub fn apply(&self, b: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder, String> {
        let mut b = b.no_proxy();
        let no = self.no.as_deref().and_then(reqwest::NoProxy::from_string);
        let bad = |v: &str, e: reqwest::Error| format!("invalid proxy '{v}': {e}");
        if let Some(v) = &self.http {
            b = b.proxy(
                reqwest::Proxy::http(v.trim())
                    .map_err(|e| bad(v, e))?
                    .no_proxy(no.clone()),
            );
        }
        if let Some(v) = &self.https {
            b = b.proxy(
                reqwest::Proxy::https(v.trim())
                    .map_err(|e| bad(v, e))?
                    .no_proxy(no.clone()),
            );
        }
        if let Some(v) = &self.all {
            b = b.proxy(
                reqwest::Proxy::all(v.trim())
                    .map_err(|e| bad(v, e))?
                    .no_proxy(no),
            );
        }
        Ok(b)
    }
}

/// Use exactly the certificates in `ca_file` as roots (`CURLOPT_CAINFO`).
/// An unreadable or empty file leaves no roots, so every HTTPS transfer
/// fails, as with curl.
pub fn apply_ca_file(
    mut b: reqwest::ClientBuilder,
    ca_file: &Path,
) -> Result<reqwest::ClientBuilder, String> {
    b = b.tls_built_in_root_certs(false);
    match std::fs::read(ca_file) {
        Ok(pem) => {
            let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| {
                format!(
                    "cannot load CA certificates from '{}': {e}",
                    ca_file.display()
                )
            })?;
            for c in certs {
                b = b.add_root_certificate(c);
            }
        }
        Err(e) => warn!(
            "cannot read 'ssl-cert-file' '{}': {e}; HTTPS downloads will fail",
            ca_file.display()
        ),
    }
    Ok(b)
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

/// The S3 error codes that are retried whatever the HTTP status
/// (`classifyError`, `s3RetryableErrors`).
const S3_RETRYABLE_ERRORS: [&str; 12] = [
    "IncompleteBody",
    "InternalError",
    "InternalFailure",
    "InternalServerError",
    "RequestExpired",
    "RequestTimeout",
    "RequestTimeTooSkewed",
    "RequestThrottled",
    "SlowDown",
    "ServiceUnavailable",
    "Throttling",
    "ThrottledException",
];

/// How much of an error response is read to find an S3 error code.
const MAX_ERROR_BODY: usize = 64 << 10;

/// The `<Code>` of an S3 `<Error>` document (`<Error>[^]*<Code>([^<]+)</Code>`).
fn s3_error_code(body: &str) -> Option<String> {
    let rest = &body[body.find("<Error>")?..];
    let start = rest.find("<Code>")? + "<Code>".len();
    let code = &rest[start..];
    let end = code.find('<')?;
    if end == 0 || !code[end..].starts_with("</Code>") {
        return None;
    }
    Some(code[..end].to_owned())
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
    /// Clients with a client certificate, by certificate.
    cert_clients: Mutex<HashMap<ClientCert, Client>>,
    settings: TransferSettings,
    slots: Option<Arc<Semaphore>>,
    rng: Mutex<u64>,
    aws: Arc<CredentialProvider>,
}

impl Transfer {
    /// A client with `settings`.
    pub fn new(settings: TransferSettings) -> Result<Self, TransferError> {
        let client = Self::client(&settings, None)
            .map_err(|m| TransferError::new(TransferErrorKind::Misc, "", m))?;
        let seed = {
            use std::hash::{BuildHasher, Hasher};
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u64(0x9e37_79b9_7f4a_7c15);
            h.finish() | 1
        };
        Ok(Self {
            client,
            cert_clients: Mutex::new(HashMap::new()),
            slots: (settings.http_connections > 0)
                .then(|| Arc::new(Semaphore::new(settings.http_connections))),
            aws: settings
                .aws
                .clone()
                .unwrap_or_else(CredentialProvider::global),
            settings,
            rng: Mutex::new(seed),
        })
    }

    fn client(settings: &TransferSettings, identity: Option<&[u8]>) -> Result<Client, String> {
        let mut b = Client::builder()
            .user_agent(settings.user_agent.clone())
            .tcp_keepalive(Duration::from_secs(60));
        if !settings.connect_timeout.is_zero() {
            b = b.connect_timeout(settings.connect_timeout);
        }
        if !settings.http2 {
            b = b.http1_only();
        }
        b = settings.proxies.apply(b)?;
        if let Some(ca) = &settings.ca_file {
            b = apply_ca_file(b, ca)?;
        }
        if let Some(pem) = identity {
            let id = reqwest::Identity::from_pem(pem)
                .map_err(|e| format!("Problem with the local SSL certificate (58): {e}"))?;
            b = b.identity(id);
        }
        b.build()
            .map_err(|e| format!("cannot create HTTP client: {}", error_chain(&e)))
    }

    /// The settings in use.
    pub fn settings(&self) -> &TransferSettings {
        &self.settings
    }

    /// A GET of `url` with the client for `o`'s certificate, signed for an
    /// S3 cache with credentials (`setupForS3`), else with the netrc
    /// credentials for its host.
    async fn request(
        &self,
        url: &Url,
        o: &RetryOverrides,
    ) -> Result<reqwest::RequestBuilder, Failure> {
        let client = if o.client_cert.is_set() {
            let mut m = self.cert_clients.lock();
            match m.get(&o.client_cert) {
                Some(c) => c.clone(),
                None => {
                    let c = o
                        .client_cert
                        .pem()
                        .and_then(|pem| Self::client(&self.settings, Some(&pem)))
                        .map_err(|e| {
                            TransferError::new(
                                TransferErrorKind::Misc,
                                url.as_str(),
                                format!("unable to download '{url}': {e}"),
                            )
                        })?;
                    m.insert(o.client_cert.clone(), c.clone());
                    c
                }
            }
        } else {
            self.client.clone()
        };
        let mut req = client.get(url.clone());
        if let Some(s3) = o.s3.as_ref().filter(|s| s.covers(url))
            && let Some(creds) = self.aws.get(s3.profile.as_deref(), Some(&s3.region)).await
        {
            for (k, v) in
                sigv4::s3_headers("GET", url, &creds, &s3.region, std::time::SystemTime::now())
            {
                req = req.header(k, v);
            }
        } else if let Some(c) = self.netrc_credentials(url) {
            req = req.basic_auth(c.login, Some(c.password));
        }
        Ok(req)
    }

    /// `CURL_NETRC_OPTIONAL`: the netrc entry for `url`'s host, unless the
    /// URL names a user.
    fn netrc_credentials(&self, url: &Url) -> Option<crate::netrc::Credentials> {
        if !url.username().is_empty() {
            return None;
        }
        let host = url.host_str()?;
        let text = std::fs::read_to_string(self.settings.netrc_file.as_ref()?).ok()?;
        crate::netrc::lookup(&text, host)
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
        let mut kind = classify_status(status.as_u16());
        if matches!(status.as_u16(), 400 | 403 | 500 | 503) {
            let mut body = Vec::new();
            let mut resp = resp;
            while body.len() < MAX_ERROR_BODY {
                match tokio::time::timeout(self.settings.stalled_download_timeout, resp.chunk())
                    .await
                {
                    Ok(Ok(Some(c))) => body.extend_from_slice(&c),
                    _ => break,
                }
            }
            if s3_error_code(&String::from_utf8_lossy(&body))
                .is_some_and(|c| S3_RETRYABLE_ERRORS.contains(&c.as_str()))
            {
                kind = TransferErrorKind::Transient;
            }
        }
        Err(Failure {
            err: TransferError {
                kind,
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
        throttle: &mut Throttle,
    ) -> Result<Option<Bytes>, TransferError> {
        let c = match tokio::time::timeout(self.settings.stalled_download_timeout, resp.chunk())
            .await
        {
            Err(_) => return Err(self.stalled(url)),
            Ok(Err(e)) => return Err(self.classify(url, &e)),
            Ok(Ok(c)) => c,
        };
        if let Some(c) = &c {
            throttle.received(c.len() as u64).await;
        }
        Ok(c)
    }

    fn throttle(&self) -> Throttle {
        Throttle::new(self.settings.download_speed.saturating_mul(1024))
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
        self.retrying(o, || true, || self.get_once(url, o, max_size))
            .await
    }

    async fn get_once(
        &self,
        url: &Url,
        o: &RetryOverrides,
        max_size: u64,
    ) -> Result<Vec<u8>, Failure> {
        let _slot = self.slot().await;
        let req = self
            .request(url, o)
            .await?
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
        let mut act = transfer_activity(url, &resp, 0);
        let mut body = Vec::new();
        let mut throttle = self.throttle();
        while let Some(c) = self.next_chunk(url, &mut resp, &mut throttle).await? {
            body.extend_from_slice(&c);
            act.received(body.len() as u64);
            if body.len() as u64 > max_size {
                return Err(TransferError::new(
                    TransferErrorKind::Misc,
                    url.as_str(),
                    format!("unable to download '{url}': file is larger than {max_size} bytes"),
                )
                .into());
            }
        }
        act.complete(body.len() as u64);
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
            || self.stream_once(url, o, &written, tx),
        )
        .await?;
        Ok(*written.lock())
    }

    async fn stream_once(
        &self,
        url: &Url,
        o: &RetryOverrides,
        written: &Mutex<u64>,
        tx: &mpsc::Sender<io::Result<Bytes>>,
    ) -> Result<(), Failure> {
        let _slot = self.slot().await;
        let offset = *written.lock();
        let mut req = self
            .request(url, o)
            .await?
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
        let mut act = transfer_activity(url, &resp, offset - skip);
        let mut received = offset - skip;
        let mut throttle = self.throttle();
        while let Some(mut c) = self.next_chunk(url, &mut resp, &mut throttle).await? {
            received += c.len() as u64;
            act.received(received);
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
        act.complete(received);
        Ok(())
    }
}

/// The `actFileTransfer` of a transfer whose response arrived
/// (`nix:src/libstore/filetransfer.cc`: the activity starts lazily with
/// the transfer, so a request that fails before any data shows none; the
/// display URI has no credentials). `base`: bytes already counted (a
/// resumed transfer). Its first result is `0`/`base` of the expected size
/// (`Content-Length`, plus `base`).
/// `download-speed` for one transfer: after each chunk, wait until the
/// average rate since the transfer started is at most `limit` bytes/s.
#[derive(Debug)]
pub struct Throttle {
    limit: u64,
    start: tokio::time::Instant,
    bytes: u64,
}

impl Throttle {
    /// `limit` in bytes/s; 0 means unlimited.
    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            start: tokio::time::Instant::now(),
            bytes: 0,
        }
    }

    /// How long to wait after `n` more bytes arrived `elapsed` after the start.
    fn delay(&mut self, n: u64, elapsed: Duration) -> Duration {
        self.bytes = self.bytes.saturating_add(n);
        if self.limit == 0 {
            return Duration::ZERO;
        }
        let due = Duration::from_secs_f64(self.bytes as f64 / self.limit as f64);
        due.saturating_sub(elapsed)
    }

    /// Wait as needed after `n` more bytes arrived.
    pub async fn received(&mut self, n: u64) {
        let d = self.delay(n, self.start.elapsed());
        if !d.is_zero() {
            tokio::time::sleep(d).await;
        }
    }
}

fn transfer_activity(url: &Url, resp: &reqwest::Response, base: u64) -> TransferProgress {
    let mut shown = url.clone();
    let _ = shown.set_username("");
    let _ = shown.set_password(None);
    let expected = resp.content_length().map_or(0, |n| n + base);
    TransferProgress::start(shown.as_str(), base, expected)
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
            || self.get_range_once(url, o, start, len, max_full),
        )
        .await
    }

    async fn get_range_once(
        &self,
        url: &Url,
        o: &RetryOverrides,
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
            .request(url, o)
            .await?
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
        let mut throttle = self.throttle();
        while let Some(c) = self.next_chunk(url, &mut resp, &mut throttle).await? {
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
    fn s3_errors() {
        let body =
            "<?xml version=\"1.0\"?><Error><Code>SlowDown</Code><Message>x</Message></Error>";
        assert_eq!(s3_error_code(body).as_deref(), Some("SlowDown"));
        assert_eq!(s3_error_code("<Code>SlowDown</Code>"), None);
        assert_eq!(s3_error_code("<Error><Code></Code></Error>"), None);
        assert!(S3_RETRYABLE_ERRORS.contains(&"RequestTimeTooSkewed"));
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
    fn throttle() {
        let mut t = Throttle::new(0);
        assert_eq!(t.delay(1 << 30, Duration::ZERO), Duration::ZERO);
        // 10 KiB/s: 20 KiB after 1 s must wait another second.
        let mut t = Throttle::new(10 * 1024);
        assert_eq!(t.delay(10 * 1024, Duration::ZERO), Duration::from_secs(1));
        assert_eq!(
            t.delay(10 * 1024, Duration::from_secs(1)),
            Duration::from_secs(1)
        );
        assert_eq!(t.delay(0, Duration::from_secs(5)), Duration::ZERO);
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
