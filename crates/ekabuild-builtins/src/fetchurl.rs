//! `builtin:fetchurl` (`nix:src/libstore/builtins/fetchurl.cc`).
//!
//! - The derivation must be fixed-output or impure, and have an `out`
//!   output.
//! - Only the `url` attribute is fetched. `urls` is ignored (upstream's
//!   `<nix/fetchurl.nix>` sets it for `nix-prefetch-url` only), and
//!   `mirror://` URLs are not expanded: that is nixpkgs' shell `fetchurl`,
//!   not the builtin, so they fail as an unsupported scheme, as with curl.
//! - For a fixed output ingested flat, each of `hashed-mirrors` is tried
//!   first as `<mirror>/<algo>/<base16 hash>`; failures are ignored.
//! - `unpack = "1"`: the download is a NAR, restored at `$out`; it is
//!   xz-decompressed first if the **main** URL ends in `.xz`.
//!   Otherwise the download is written to `$out` as a regular file.
//! - `executable = "1"`: `$out` is made `0755`.
//! - HTTP `Content-Encoding` (br, gzip, zstd) is decoded transparently, as
//!   curl does with `CURLOPT_ACCEPT_ENCODING ""`.
//! - netrc credentials (`netrc-file`, passed in the [`Context`]) are sent
//!   for the matching host, **over HTTPS only** (design note for
//!   CVE-2024-47174: a credential never reaches a non-TLS URL; curl would
//!   also send them over plain HTTP). They are dropped on a cross-host
//!   redirect.
//! - TLS roots: exactly the `ssl-cert-file` contents from the context (none
//!   if it was unreadable, as upstream's empty CA file); without a context,
//!   the native roots.
//! - `s3://` URLs (`FileTransferRequest::setupForS3`): rewritten to the
//!   bucket's `https://` URL ([`ekabuild_subst::s3::S3Url`]) and, with the
//!   daemon's pre-resolved credentials from the context, signed with
//!   SigV4 for the URL's `region` (else sent anonymously).
//! - Proxies come from the impure `http_proxy`/`https_proxy`/`all_proxy`/
//!   `no_proxy` variables, which `<nix/fetchurl.nix>` lists in
//!   `impureEnvVars`, read as libcurl reads them
//!   ([`ekabuild_subst::transfer::ProxyEnv`]: `HTTP_PROXY` is ignored).
//!
//! The output hash is checked by output registration, not here.

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use bytes::Bytes;
use ekabuild_subst::{Compression, netrc};
use reqwest::{StatusCode, Url, header};

use crate::attrs::Attrs;
use crate::error::{Error, hl, hl_path};
use crate::{Context, nar};

/// The builtin.
pub fn run(attrs: &Attrs, ctx: Option<&Context>) -> Result<(), Error> {
    let out = attrs
        .output("out")
        .ok_or_else(|| Error::new("'builtin:fetchurl' requires an 'out' output".to_owned()))?;

    let (fixed, impure) =
        match ctx {
            Some(c) => (c.fixed_output.clone(), c.impure),
            None => {
                // No context: decide from the env, as `derivationStrict` does.
                let fixed = attrs.get("outputHash")?.filter(|h| !h.is_empty()).map(|_| {
                    crate::FixedOutput {
                        flat: false,
                        algo: String::new(),
                        base16: String::new(),
                    }
                });
                (fixed, attrs.get("__impure")?.as_deref() == Some("1"))
            }
        };
    if fixed.is_none() && !impure {
        return Err(Error::new(
            "'builtin:fetchurl' must be a fixed-output or impure derivation".to_owned(),
        ));
    }

    let main_url = attrs.require("url")?;
    let unpack = attrs.get("unpack")?.as_deref() == Some("1");
    let executable = attrs.get("executable")?.as_deref() == Some("1");
    let xz = unpack && main_url.ends_with(".xz");

    let dl = Downloader::new(ctx)?;
    let fetch = |url: &str| -> Result<(), Error> {
        remove_partial(&out)?;
        let src = dl.open(url)?;
        let mut src: Box<dyn Read + Send> = if xz {
            Compression::Xz
                .decoder(src)
                .map_err(|e| Error::new(e.to_string()))?
        } else {
            src
        };
        if unpack {
            nar::restore(src, &out)?;
        } else {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o666)
                .open(&out)
                .map_err(|e| Error::io(format!("opening file {}", hl_path(&out)), &e))?;
            io::copy(&mut src, &mut f).map_err(|e| read_or_write_error(url, &out, e))?;
            f.flush()
                .map_err(|e| Error::io(format!("writing to file {}", hl_path(&out)), &e))?;
        }
        if executable {
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| Error::io(format!("changing mode of {}", hl_path(&out)), &e))?;
        }
        Ok(())
    };

    if let (Some(f), Some(c)) = (&fixed, ctx)
        && f.flat
    {
        for mirror in &c.hashed_mirrors {
            let mut m = mirror.clone();
            if !m.ends_with('/') {
                m.push('/');
            }
            match fetch(&format!("{m}{}/{}", f.algo, f.base16)) {
                Ok(()) => return Ok(()),
                // Upstream: `debug(e.what())`.
                Err(_) => continue,
            }
        }
    }

    fetch(&main_url)
}

/// Remove what a failed earlier attempt left at `out`.
fn remove_partial(out: &Path) -> Result<(), Error> {
    let res = match std::fs::symlink_metadata(out) {
        Err(_) => return Ok(()),
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(out),
        Ok(_) => std::fs::remove_file(out),
    };
    res.map_err(|e| Error::io(format!("removing {}", hl_path(out)), &e))
}

/// Download errors surface from the reader as [`io::ErrorKind::Other`]
/// wrapping a [`DownloadError`]; everything else is a write error.
fn read_or_write_error(url: &str, out: &Path, e: io::Error) -> Error {
    if let Some(d) = download_failure(&e) {
        return d;
    }
    if e.kind() == io::ErrorKind::InvalidData || e.kind() == io::ErrorKind::UnexpectedEof {
        return Error::new(format!("unable to download '{}': {e}", hl(url)));
    }
    Error::io(format!("writing to file {}", hl_path(out)), &e)
}

#[derive(Debug)]
struct DownloadError(String);

/// The download failure carried by a read error, if it is one.
pub(crate) fn download_failure(e: &io::Error) -> Option<Error> {
    e.get_ref()
        .and_then(|i| i.downcast_ref::<DownloadError>())
        .map(|d| Error::new(d.0.clone()))
}

impl std::fmt::Display for DownloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DownloadError {}

fn download_error(msg: String) -> io::Error {
    io::Error::other(DownloadError(msg))
}

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_ATTEMPTS: u32 = 5;
const RETRY_DELAY: Duration = Duration::from_millis(100);
const RETRY_MAX_DELAY: Duration = Duration::from_secs(60);

/// A `FileTransfer` for one builtin run.
struct Downloader {
    netrc: Option<String>,
    aws: Option<ekabuild_subst::s3::Credentials>,
    ca_file: Option<Option<String>>,
    user_agent: String,
    connect_timeout: Duration,
    stalled_timeout: Duration,
    attempts: u32,
    /// `download-speed` in bytes/s (0: unlimited).
    speed: u64,
}

impl Downloader {
    fn new(ctx: Option<&Context>) -> Result<Self, Error> {
        let secs = |s: u64| {
            if s == 0 {
                DEFAULT_TIMEOUT
            } else {
                Duration::from_secs(s)
            }
        };
        let suffix = ctx.map(|c| c.user_agent_suffix.as_str()).unwrap_or("");
        let mut user_agent = concat!("ekabuild/", env!("CARGO_PKG_VERSION")).to_owned();
        if !suffix.is_empty() {
            user_agent.push(' ');
            user_agent.push_str(suffix);
        }
        Ok(Self {
            netrc: ctx.and_then(|c| c.netrc.clone()),
            aws: ctx.and_then(|c| c.aws_credentials.as_ref()).map(|a| {
                ekabuild_subst::s3::Credentials {
                    access_key_id: a.access_key_id.clone(),
                    secret_access_key: a.secret_access_key.clone(),
                    session_token: a.session_token.clone(),
                }
            }),
            ca_file: ctx.map(|c| c.ca_file.clone()),
            user_agent,
            connect_timeout: secs(ctx.map_or(0, |c| c.connect_timeout_secs)),
            stalled_timeout: secs(ctx.map_or(0, |c| c.stalled_download_timeout_secs)),
            attempts: ctx.map_or(DEFAULT_ATTEMPTS, |c| c.download_attempts.max(1)),
            speed: ctx.map_or(0, |c| c.download_speed.saturating_mul(1024)),
        })
    }

    /// Start downloading `url`; HTTP errors are reported here, errors
    /// after the first byte from the reader.
    fn open(&self, url: &str) -> Result<Box<dyn Read + Send>, Error> {
        let unable = |why: String| Error::new(format!("unable to download '{}': {why}", hl(url)));
        let parsed = Url::parse(url).map_err(|e| unable(format!("invalid URL: {e}")))?;
        match parsed.scheme() {
            "file" => {
                if !matches!(parsed.host_str(), None | Some("") | Some("localhost")) {
                    return Err(unable(
                        "URL using bad/illegal format or missing URL (3)".into(),
                    ));
                }
                let path = parsed.to_file_path().map_err(|()| {
                    unable("URL using bad/illegal format or missing URL (3)".into())
                })?;
                match std::fs::metadata(&path) {
                    Ok(m) if m.is_file() => {}
                    _ => return Err(unable("Couldn't read a file:// file (37)".into())),
                }
                let f = std::fs::File::open(&path)
                    .map_err(|_| unable("Couldn't read a file:// file (37)".into()))?;
                Ok(Box::new(f))
            }
            "http" | "https" => self.open_http(parsed, None),
            "s3" => {
                let s3 = ekabuild_subst::s3::S3Url::parse(url, true).map_err(Error::new)?;
                let https = s3.to_https_url().map_err(Error::new)?;
                let signing = self
                    .aws
                    .clone()
                    .map(|c| (c, s3.signing_region().to_owned()));
                self.open_http(https, signing)
            }
            other => Err(unable(format!(
                "Protocol \"{other}\" not supported or disabled in libcurl (1)"
            ))),
        }
    }

    fn client(&self) -> Result<reqwest::Client, String> {
        let mut b = reqwest::Client::builder()
            .user_agent(self.user_agent.clone())
            .connect_timeout(self.connect_timeout)
            .redirect(reqwest::redirect::Policy::limited(10))
            .tcp_keepalive(Duration::from_secs(30));
        // The build's environment, where `impureEnvVars` put the daemon's
        // proxy variables; read as libcurl does.
        b = ekabuild_subst::transfer::ProxyEnv::from_env().apply(b)?;
        if let Some(ca) = &self.ca_file {
            b = b.tls_built_in_root_certs(false);
            if let Some(pem) = ca {
                let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
                    .map_err(|e| format!("cannot load CA certificates: {e}"))?;
                for c in certs {
                    b = b.add_root_certificate(c);
                }
            }
        }
        b.build()
            .map_err(|e| format!("cannot create HTTP client: {}", error_chain(&e)))
    }

    fn open_http(
        &self,
        url: Url,
        s3: Option<(ekabuild_subst::s3::Credentials, String)>,
    ) -> Result<Box<dyn Read + Send>, Error> {
        let shown = url.to_string();
        let unable =
            |why: String| Error::new(format!("unable to download '{}': {why}", hl(&shown)));
        let client = self.client().map_err(unable)?;
        let creds = match (&self.netrc, url.scheme(), url.host_str()) {
            _ if s3.is_some() => None,
            (Some(n), "https", Some(host)) if url.username().is_empty() => netrc::lookup(n, host),
            _ => None,
        };
        let (tx, rx) = mpsc::sync_channel::<Msg>(16);
        let job = Job {
            client,
            url,
            creds,
            s3,
            stalled: self.stalled_timeout,
            attempts: self.attempts,
            speed: self.speed,
        };
        std::thread::Builder::new()
            .name("fetchurl".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = tx.send(Msg::Failed(format!("cannot start runtime: {e}")));
                        return;
                    }
                };
                rt.block_on(job.run(&tx));
            })
            .map_err(|e| unable(format!("cannot start download thread: {e}")))?;
        match rx.recv() {
            Ok(Msg::Start(enc)) => {
                let body = ChannelReader {
                    rx,
                    buf: Bytes::new(),
                };
                enc.decoder(body).map_err(|e| unable(e.to_string()))
            }
            Ok(Msg::Failed(m)) => Err(Error::new(m)),
            Ok(Msg::Data(_)) | Err(_) => Err(unable("download thread failed".into())),
        }
    }
}

enum Msg {
    /// The response is good; its `Content-Encoding`.
    Start(Compression),
    Data(Bytes),
    /// A complete error message.
    Failed(String),
}

struct ChannelReader {
    rx: mpsc::Receiver<Msg>,
    buf: Bytes,
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.buf.is_empty() {
            match self.rx.recv() {
                Ok(Msg::Data(b)) => self.buf = b,
                Ok(Msg::Failed(m)) => return Err(download_error(m)),
                // The sender is dropped after the last chunk.
                Ok(Msg::Start(_)) | Err(_) => return Ok(0),
            }
        }
        let n = out.len().min(self.buf.len());
        out[..n].copy_from_slice(&self.buf[..n]);
        let _ = self.buf.split_to(n);
        Ok(n)
    }
}

struct Job {
    client: reqwest::Client,
    url: Url,
    creds: Option<netrc::Credentials>,
    /// Sign as S3 (SigV4) with these credentials for this region.
    s3: Option<(ekabuild_subst::s3::Credentials, String)>,
    stalled: Duration,
    attempts: u32,
    /// `download-speed` in bytes/s (0: unlimited).
    speed: u64,
}

/// One failed attempt: the message and whether it is worth retrying.
struct Failure {
    msg: String,
    transient: bool,
}

impl Job {
    fn unable(&self, why: impl std::fmt::Display) -> String {
        format!("unable to download '{}': {why}", hl(&self.url))
    }

    async fn run(self, tx: &mpsc::SyncSender<Msg>) {
        let mut attempt = 0;
        let resp = loop {
            attempt += 1;
            match self.start().await {
                Ok(r) => break r,
                Err(f) if f.transient && attempt < self.attempts => {
                    let backoff = RETRY_DELAY
                        .saturating_mul(1 << (attempt - 1).min(20))
                        .min(RETRY_MAX_DELAY);
                    tokio::time::sleep(backoff).await;
                }
                Err(f) => {
                    let _ = tx.send(Msg::Failed(f.msg));
                    return;
                }
            }
        };
        self.stream(resp, tx).await;
    }

    async fn start(&self) -> Result<reqwest::Response, Failure> {
        let mut req = self
            .client
            .get(self.url.clone())
            .header(header::ACCEPT_ENCODING, "br, gzip, zstd");
        if let Some(c) = &self.creds {
            req = req.basic_auth(&c.login, Some(&c.password));
        }
        if let Some((creds, region)) = &self.s3 {
            for (k, v) in ekabuild_subst::s3::sigv4::s3_headers(
                "GET",
                &self.url,
                creds,
                region,
                std::time::SystemTime::now(),
            ) {
                req = req.header(k, v);
            }
        }
        let resp = match tokio::time::timeout(self.stalled, req.send()).await {
            Err(_) => {
                return Err(Failure {
                    msg: self.unable(format!(
                        "Timeout was reached: no data received for {} s (28)",
                        self.stalled.as_secs()
                    )),
                    transient: false,
                });
            }
            Ok(Err(e)) => {
                return Err(Failure {
                    msg: self.unable(error_chain(&e)),
                    transient: !(e.is_timeout() || e.is_builder() || e.is_redirect()),
                });
            }
            Ok(Ok(r)) => r,
        };
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let code = status.as_u16();
        Err(Failure {
            msg: self.unable(format!("HTTP error {code}")),
            transient: is_transient(status),
        })
    }

    async fn stream(&self, mut resp: reqwest::Response, tx: &mpsc::SyncSender<Msg>) {
        let enc = match resp.headers().get(header::CONTENT_ENCODING) {
            None => Compression::None,
            Some(v) => match v.to_str().ok().and_then(Compression::from_content_encoding) {
                Some(c) => c,
                None => {
                    let _ = tx.send(Msg::Failed(
                        self.unable(format!("unsupported Content-Encoding {v:?}")),
                    ));
                    return;
                }
            },
        };
        if tx.send(Msg::Start(enc)).is_err() {
            return;
        }
        let mut throttle = ekabuild_subst::transfer::Throttle::new(self.speed);
        loop {
            match tokio::time::timeout(self.stalled, resp.chunk()).await {
                Err(_) => {
                    let _ = tx.send(Msg::Failed(self.unable(format!(
                        "Timeout was reached: no data received for {} s (28)",
                        self.stalled.as_secs()
                    ))));
                    return;
                }
                Ok(Err(e)) => {
                    let _ = tx.send(Msg::Failed(self.unable(error_chain(&e))));
                    return;
                }
                Ok(Ok(None)) => return,
                Ok(Ok(Some(c))) => {
                    throttle.received(c.len() as u64).await;
                    if tx.send(Msg::Data(c)).is_err() {
                        return;
                    }
                }
            }
        }
    }
}

/// Upstream's `FileTransfer` error classes: 408, 429 and most 5xx are
/// transient; other 4xx and 501/505/511 are not.
fn is_transient(s: StatusCode) -> bool {
    match s.as_u16() {
        408 | 429 => true,
        501 | 505 | 511 => false,
        c => c >= 500,
    }
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(c) = src {
        let cs = c.to_string();
        if !s.contains(&cs) {
            s.push_str(": ");
            s.push_str(&cs);
        }
        src = c.source();
    }
    s
}
