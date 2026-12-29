//! `s3://` binary caches and objects, read-only (Decision 40 (b),
//! concern 25 (c)).
//!
//! Upstream 2.37 (`nix:src/libstore/s3-binary-cache-store.cc`,
//! `s3-url.cc`, `aws-creds.cc`, `filetransfer.cc`) treats an S3 binary
//! cache as an HTTP binary cache whose file URLs are `s3://` URLs:
//! `FileTransferRequest::setupForS3` rewrites `s3://<bucket>/<key>?…` to
//! an `https://` URL ([`S3Url::to_https_url`]), resolves AWS credentials
//! ([`creds`]) and has curl sign the request with SigV4 for the URL's
//! region and service `s3` ([`sigv4`]). Without credentials the request
//! goes out unsigned (a public bucket). Everything else (narinfo and NAR
//! handling, `nix-cache-info`, priorities, trust, the 60 s disable on
//! errors, 403 meaning "absent") is the HTTP binary cache's.
//!
//! URL parameters (`S3BinaryCacheStoreConfig::s3UriSettings`):
//! - `region` (default `us-east-1`): the signing region and the AWS host
//!   `s3.<region>.amazonaws.com`;
//! - `endpoint`: an S3-compatible service, a full URL
//!   (`http://localhost:9000`) or, deprecated, a bare authority
//!   (`host:port`, with `scheme`);
//! - `scheme` (deprecated, default `https`): for AWS and bare-authority
//!   endpoints;
//! - `profile`: the AWS profile for credentials;
//! - `addressing-style`: `auto` (virtual-hosted for AWS, path-style for a
//!   custom endpoint, path-style for buckets with dots), `path` or
//!   `virtual` (an error for dotted buckets).
//!
//! A `versionId` query parameter of an object URL (`builtin:fetchurl`) is
//! kept. Upload parameters (`multipart-*`, `storage-class`) are accepted
//! and unused: substitution only reads.

pub mod creds;
pub mod sigv4;

use std::sync::atomic::{AtomicBool, Ordering};

use reqwest::Url;
use tracing::warn;

pub use creds::{CredentialProvider, Credentials};

/// The URL parameters that belong to the S3 URL itself (`s3UriSettings`).
pub const S3_URI_PARAMS: &[&str] = &[
    "profile",
    "region",
    "scheme",
    "endpoint",
    "addressing-style",
];

/// Write-only parameters of the S3 store, accepted and ignored here.
pub const S3_UPLOAD_PARAMS: &[&str] = &[
    "multipart-upload",
    "multipart-chunk-size",
    "multipart-threshold",
    "buffer-size",
    "storage-class",
];

/// `S3AddressingStyle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddressingStyle {
    #[default]
    Auto,
    Path,
    Virtual,
}

impl AddressingStyle {
    /// `parseS3AddressingStyle`.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "auto" => Ok(Self::Auto),
            "path" => Ok(Self::Path),
            "virtual" => Ok(Self::Virtual),
            _ => Err(format!(
                "unknown S3 addressing style '{s}', expected 'auto', 'path', or 'virtual'"
            )),
        }
    }
}

/// The `endpoint` parameter.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Endpoint {
    /// AWS: `s3.<region>.amazonaws.com`.
    #[default]
    Aws,
    /// A bare `host[:port]` (deprecated form).
    Authority { host: String, port: Option<u16> },
    /// A full URL.
    Url(Url),
}

/// A parsed `s3://` URL (`ParsedS3URL`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct S3Url {
    pub bucket: String,
    /// The object key's path segments, decoded (empty for a bucket).
    pub key: Vec<String>,
    pub profile: Option<String>,
    pub region: Option<String>,
    pub scheme: Option<String>,
    pub version_id: Option<String>,
    pub addressing_style: Option<AddressingStyle>,
    pub endpoint: Endpoint,
}

static WARNED_SCHEME: AtomicBool = AtomicBool::new(false);
static WARNED_BARE_ENDPOINT: AtomicBool = AtomicBool::new(false);
static WARNED_DOTTED: AtomicBool = AtomicBool::new(false);

fn warn_once(flag: &AtomicBool, msg: impl FnOnce() -> String) {
    if !flag.swap(true, Ordering::Relaxed) {
        warn!("{}", msg());
    }
}

fn decode(s: &str) -> String {
    String::from_utf8_lossy(&sigv4::percent_decode(s)).into_owned()
}

impl S3Url {
    /// `ParsedS3URL::parse` of `s3://<bucket>[/<key>][?<params>]`. With
    /// `need_key`, a URL without a key is an error (an object URL);
    /// without, the key may be empty (a store URL).
    pub fn parse(url: &str, need_key: bool) -> Result<Self, String> {
        let bad = |why: &str| format!("while parsing S3 URI: '{url}': {why}");
        let rest = url
            .strip_prefix("s3://")
            .ok_or_else(|| bad("URI scheme is not 's3'"))?;
        let (rest, _fragment) = rest.split_once('#').unwrap_or((rest, ""));
        let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
        let (bucket, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let bucket = decode(bucket);
        // A registered name: no IP literals, no userinfo or port.
        if bucket.is_empty()
            || bucket.contains(['@', ':', '[', ']', '/'])
            || bucket.parse::<std::net::Ipv4Addr>().is_ok()
        {
            return Err(bad("URI has a missing or invalid bucket name"));
        }
        let key: Vec<String> = if path.is_empty() {
            Vec::new()
        } else {
            path[1..].split('/').map(decode).collect()
        };
        let key = if key.len() == 1 && key[0].is_empty() {
            Vec::new()
        } else {
            key
        };
        if need_key && key.is_empty() {
            return Err(bad("URI has a missing or invalid key"));
        }
        let mut s = Self {
            bucket,
            key,
            ..Self::default()
        };
        let mut endpoint = None;
        // `decodeQuery` keeps the first of duplicate parameters.
        let mut seen = std::collections::HashSet::new();
        for kv in query.split('&').filter(|kv| !kv.is_empty()) {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            let (k, v) = (decode(k), decode(v));
            if !seen.insert(k.clone()) {
                continue;
            }
            match k.as_str() {
                "profile" => s.profile = Some(v),
                "region" => s.region = Some(v),
                "scheme" => s.scheme = Some(v),
                "versionId" => s.version_id = Some(v),
                "addressing-style" => {
                    s.addressing_style = Some(AddressingStyle::parse(&v).map_err(|e| bad(&e))?)
                }
                "endpoint" => endpoint = Some(v),
                _ => {}
            }
        }
        s.set_endpoint(endpoint.as_deref())?;
        Ok(s)
    }

    /// Set `endpoint` (and warn about the deprecated forms, once).
    pub fn set_endpoint(&mut self, endpoint: Option<&str>) -> Result<(), String> {
        if let Some(scheme) = &self.scheme {
            warn_once(&WARNED_SCHEME, || {
                format!(
                    "the S3 'scheme' parameter is deprecated; specify the scheme in the \
                     'endpoint' URL instead, e.g. 'endpoint={scheme}://...'"
                )
            });
        }
        self.endpoint = match endpoint {
            None => Endpoint::Aws,
            Some(e) if e.contains("://") => Endpoint::Url(
                Url::parse(e).map_err(|err| format!("invalid S3 endpoint '{e}': {err}"))?,
            ),
            Some(e) => {
                warn_once(&WARNED_BARE_ENDPOINT, || {
                    format!(
                        "the S3 'endpoint' value '{e}' does not specify a scheme; this form is \
                         deprecated, use a full URL such as 'https://{e}' instead"
                    )
                });
                let (host, port) = match e.rsplit_once(':') {
                    Some((h, p)) if !h.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                        let port = p
                            .parse()
                            .map_err(|_| format!("invalid port in S3 endpoint '{e}'"))?;
                        (h.to_owned(), Some(port))
                    }
                    _ => (e.to_owned(), None),
                };
                Endpoint::Authority { host, port }
            }
        };
        Ok(())
    }

    /// The signing region (`region`, default `us-east-1`).
    pub fn signing_region(&self) -> &str {
        self.region.as_deref().unwrap_or("us-east-1")
    }

    /// `ParsedS3URL::toHttpsUrl`: the `https://` (or `http://`) URL of the
    /// bucket or object.
    pub fn to_https_url(&self) -> Result<Url, String> {
        let region = self.signing_region();
        let scheme = self.scheme.as_deref().unwrap_or("https");
        let style = self.addressing_style.unwrap_or_default();
        let dotted = self.bucket.contains('.');
        let use_virtual = |default_virtual: bool| -> Result<bool, String> {
            let v = if default_virtual {
                style != AddressingStyle::Path
            } else {
                style == AddressingStyle::Virtual
            };
            if v && dotted {
                if style == AddressingStyle::Virtual {
                    return Err(format!(
                        "bucket name '{}' contains a dot, which is incompatible with \
                         virtual-hosted-style addressing (causes TLS certificate errors); use \
                         'addressing-style=path' or 'addressing-style=auto' instead",
                        self.bucket
                    ));
                }
                warn_once(&WARNED_DOTTED, || {
                    format!(
                        "bucket name '{}' contains a dot; falling back to path-style addressing \
                         (virtual-hosted-style requires non-dotted bucket names for TLS \
                         certificate validity); set 'addressing-style=path' to silence this \
                         warning",
                        self.bucket
                    )
                });
                return Ok(false);
            }
            Ok(v)
        };
        let (scheme, authority, mut path, virt) = match &self.endpoint {
            Endpoint::Aws => {
                let v = use_virtual(true)?;
                let host = if v {
                    format!("{}.s3.{region}.amazonaws.com", self.bucket)
                } else {
                    format!("s3.{region}.amazonaws.com")
                };
                (scheme.to_owned(), host, String::new(), v)
            }
            Endpoint::Authority { host, port } => {
                let v = use_virtual(false)?;
                if v && host.is_empty() {
                    return Err(
                        "cannot use virtual-hosted-style addressing with an endpoint \
                                without a hostname; use 'addressing-style=path' instead"
                            .to_owned(),
                    );
                }
                let host = if v {
                    format!("{}.{host}", self.bucket)
                } else {
                    host.clone()
                };
                let auth = match port {
                    Some(p) => format!("{host}:{p}"),
                    None => host,
                };
                (scheme.to_owned(), auth, String::new(), v)
            }
            Endpoint::Url(u) => {
                let v = use_virtual(false)?;
                let Some(host) = u.host_str().filter(|h| !h.is_empty()) else {
                    return Err(format!("S3 endpoint '{u}' has no authority (hostname)"));
                };
                let host = if v {
                    format!("{}.{host}", self.bucket)
                } else {
                    host.to_owned()
                };
                let auth = match u.port() {
                    Some(p) => format!("{host}:{p}"),
                    None => host,
                };
                let prefix = u.path().trim_end_matches('/').to_owned();
                (u.scheme().to_owned(), auth, prefix, v)
            }
        };
        if !virt {
            path.push('/');
            path.push_str(&sigv4::uri_encode(self.bucket.as_bytes(), false));
        }
        for seg in &self.key {
            path.push('/');
            path.push_str(&sigv4::uri_encode(seg.as_bytes(), false));
        }
        if path.is_empty() {
            path.push('/');
        }
        let mut s = format!("{scheme}://{authority}{path}");
        if let Some(v) = &self.version_id {
            s.push_str("?versionId=");
            s.push_str(&sigv4::uri_encode(v.as_bytes(), false));
        }
        Url::parse(&s).map_err(|e| format!("invalid S3 URL '{s}': {e}"))
    }
}

/// How the requests of one S3 cache are signed (carried in
/// [`RetryOverrides`](crate::transfer::RetryOverrides)): URLs under
/// `base` are signed for `region` with the credentials of `profile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Signing {
    /// The bucket's root URL (ends in `/`).
    pub base: Url,
    pub region: String,
    pub profile: Option<String>,
}

impl S3Signing {
    /// Whether `url` is an object of this bucket.
    pub fn covers(&self, url: &Url) -> bool {
        url.scheme() == self.base.scheme()
            && url.host_str() == self.base.host_str()
            && url.port_or_known_default() == self.base.port_or_known_default()
            && url.path().starts_with(self.base.path())
    }

    /// An object URL of this bucket as upstream builds it: the relative
    /// path's query is dropped except `versionId` (`toHttpsUrl` keeps only
    /// that).
    pub fn object_url(&self, mut url: Url) -> Url {
        if self.covers(&url) && url.query().is_some() {
            let version: Option<String> = url
                .query()
                .unwrap_or("")
                .split('&')
                .find_map(|kv| kv.strip_prefix("versionId="))
                .map(str::to_owned);
            url.set_query(None);
            if let Some(v) = version {
                url.set_query(Some(&format!("versionId={v}")));
            }
        }
        url
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn https(u: &str) -> String {
        S3Url::parse(u, true)
            .unwrap()
            .to_https_url()
            .unwrap()
            .to_string()
    }

    #[test]
    fn urls_as_upstream() {
        // `nix:src/libstore-tests/s3-url.cc` cases.
        assert_eq!(
            https("s3://my-bucket/my-key.txt"),
            "https://my-bucket.s3.us-east-1.amazonaws.com/my-key.txt"
        );
        assert_eq!(
            https("s3://prod-cache/nix/store/abc123.nar.xz?region=eu-west-1"),
            "https://prod-cache.s3.eu-west-1.amazonaws.com/nix/store/abc123.nar.xz"
        );
        assert_eq!(
            https("s3://bucket/key?endpoint=http://localhost:9000&region=x"),
            "http://localhost:9000/bucket/key"
        );
        assert_eq!(
            https("s3://bucket/key?endpoint=minio.local:9000&scheme=http"),
            "http://minio.local:9000/bucket/key"
        );
        assert_eq!(
            https("s3://bucket/key?endpoint=minio.local"),
            "https://minio.local/bucket/key"
        );
        assert_eq!(
            https("s3://bucket/a/b?addressing-style=path&region=us-west-2"),
            "https://s3.us-west-2.amazonaws.com/bucket/a/b"
        );
        assert_eq!(
            https("s3://bucket/k?endpoint=https://minio.example.com&addressing-style=virtual"),
            "https://bucket.minio.example.com/k"
        );
        assert_eq!(
            https("s3://my.bucket/k"),
            "https://s3.us-east-1.amazonaws.com/my.bucket/k"
        );
        assert_eq!(
            https("s3://bucket/k?versionId=abc%20d&profile=p"),
            "https://bucket.s3.us-east-1.amazonaws.com/k?versionId=abc%20d"
        );
        assert_eq!(
            https("s3://bucket/k?endpoint=https://h.example/prefix/"),
            "https://h.example/prefix/bucket/k"
        );
        assert_eq!(
            https("s3://bucket/a%2Bb/c d"),
            "https://bucket.s3.us-east-1.amazonaws.com/a%2Bb/c%20d"
        );
        // Duplicates: the first wins.
        assert_eq!(
            https(
                "s3://bucket/key?region=us-west-2&profile=prod&endpoint=custom.s3.com\
                 &scheme=http&region=us-east-1"
            ),
            "http://custom.s3.com/bucket/key"
        );
        let s = S3Url::parse("s3://b/k?region=us-west-2&region=us-east-1", true).unwrap();
        assert_eq!(s.signing_region(), "us-west-2");
        assert_eq!(
            https("s3://bucket/key?endpoint=localhost:9000"),
            "https://localhost:9000/bucket/key"
        );
        assert_eq!(
            https("s3://bucket/key?endpoint=https://minio.local&scheme=http"),
            "https://minio.local/bucket/key"
        );
        assert!(
            S3Url::parse("s3://my.bucket/k?addressing-style=virtual", true)
                .unwrap()
                .to_https_url()
                .is_err()
        );
        assert!(S3Url::parse("s3://bucket?addressing-style=x", false).is_err());
        assert!(S3Url::parse("s3://bucket", true).is_err());
        assert!(S3Url::parse("s3:///key", true).is_err());
        assert!(S3Url::parse("s3://1.2.3.4/key", true).is_err());
        let s = S3Url::parse("s3://bucket?profile=p&region=r", false).unwrap();
        assert_eq!(
            (s.profile.as_deref(), s.region.as_deref(), s.key.len()),
            (Some("p"), Some("r"), 0)
        );
        assert_eq!(
            s.to_https_url().unwrap().as_str(),
            "https://bucket.s3.r.amazonaws.com/"
        );
    }

    #[test]
    fn signing_scope() {
        let base = Url::parse("http://localhost:9000/bucket/").unwrap();
        let s = S3Signing {
            base: base.clone(),
            region: "us-east-1".into(),
            profile: None,
        };
        let nar = base.join("nar/x.nar.xz?hash=abc&versionId=7").unwrap();
        assert!(s.covers(&nar));
        assert_eq!(
            s.object_url(nar).as_str(),
            "http://localhost:9000/bucket/nar/x.nar.xz?versionId=7"
        );
        let other = Url::parse("http://localhost:9000/other/x").unwrap();
        assert!(!s.covers(&other));
        let other = Url::parse("https://cdn.example/x?a=1").unwrap();
        assert!(!s.covers(&other));
        assert_eq!(s.object_url(other.clone()), other);
    }
}
