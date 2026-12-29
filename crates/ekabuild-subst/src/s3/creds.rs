//! AWS credentials, resolved as upstream's provider chain
//! (`nix:src/libstore/aws-creds.cc`, `createProviderForProfile`, on
//! aws-c-auth): **environment → (SSO) → profile → STS web identity → ECS
//! → IMDS**, the first that yields credentials wins; none means an
//! anonymous (unsigned) request (`maybeGetCredentials`).
//!
//! - **Environment:** `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (both
//!   non-empty), `AWS_SESSION_TOKEN`. Used whatever the `profile`.
//! - **Profile:** the URL's `profile`, else `AWS_PROFILE`, else `default`,
//!   from the shared config file (`AWS_CONFIG_FILE`, default
//!   `~/.aws/config`, sections `[default]` and `[profile <name>]`) and the
//!   shared credentials file (`AWS_SHARED_CREDENTIALS_FILE`, default
//!   `~/.aws/credentials`, sections `[<name>]`), the latter winning per key:
//!   `aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`.
//!   `~` is the daemon's `HOME`.
//! - **STS web identity** (EKS IRSA, GitHub OIDC):
//!   `AWS_WEB_IDENTITY_TOKEN_FILE` and `AWS_ROLE_ARN` (or the profile's
//!   `web_identity_token_file`/`role_arn`), `AWS_ROLE_SESSION_NAME` (or
//!   `role_session_name`), `AssumeRoleWithWebIdentity` at
//!   `sts.<region>.amazonaws.com`; the region is `AWS_REGION`, else
//!   `AWS_DEFAULT_REGION`, else the URL's `region`, else the profile's.
//! - **ECS** (and EKS Pod Identity): `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`
//!   (on `169.254.170.2`) or `AWS_CONTAINER_CREDENTIALS_FULL_URI`, with
//!   `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` or
//!   `AWS_CONTAINER_AUTHORIZATION_TOKEN` as `Authorization`. When set, IMDS
//!   is skipped (they are mutually exclusive upstream).
//! - **IMDS** (EC2 instance profiles): IMDSv2 (session token), falling back
//!   to IMDSv1 when the token request is refused; skipped with
//!   `AWS_EC2_METADATA_DISABLED=true`. `AWS_EC2_METADATA_SERVICE_ENDPOINT`
//!   moves it (as the AWS SDKs read it).
//!
//! Not implemented (falls through to the next provider, with a warning):
//! **SSO** profiles (`sso_session`/`sso_start_url`, token cache under
//! `~/.aws/sso/cache`) and **role assumption** from a profile
//! (`role_arn` with `source_profile` or `credential_source`). Upstream's
//! chain has no `credential_process` provider either.
//!
//! Static credentials (environment, files) are read for every request, so
//! rotated files take effect at once (upstream reads them once per
//! process). Credentials from STS, ECS and IMDS are cached per
//! (profile, region) until five minutes before they expire; a chain that
//! found nothing there is retried after five minutes, so a host without
//! IMDS pays its connect timeout once per period, not per request.

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use reqwest::Client;
use tracing::{debug, warn};

/// AWS credentials (`AwsCredentials`).
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Reads an environment variable.
pub type EnvFn = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Where the network providers live (overridable for tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    /// IMDS (`http://169.254.169.254`).
    pub imds: String,
    /// The host of `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`
    /// (`http://169.254.170.2`).
    pub ecs: String,
    /// STS; `None`: `https://sts.<region>.amazonaws.com`.
    pub sts: Option<String>,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            imds: "http://169.254.169.254".to_owned(),
            ecs: "http://169.254.170.2".to_owned(),
            sts: None,
        }
    }
}

/// How long credentials without an expiry from a network provider are
/// reused, and how long an empty chain is remembered.
const NETWORK_TTL: Duration = Duration::from_secs(300);
/// Credentials are refreshed this long before they expire.
const EXPIRY_MARGIN: Duration = Duration::from_secs(300);

type CacheEntry = (Option<Credentials>, Instant);

/// The credential provider chain (`AwsCredentialProvider`).
pub struct CredentialProvider {
    env: EnvFn,
    endpoints: Endpoints,
    client: OnceLock<Option<Client>>,
    /// (profile, region) -> (credentials or none, valid until).
    cache: Mutex<HashMap<(String, String), CacheEntry>>,
}

impl fmt::Debug for CredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialProvider")
            .field("endpoints", &self.endpoints)
            .finish_non_exhaustive()
    }
}

impl CredentialProvider {
    /// A chain reading `env` (and the files it names).
    pub fn new(env: EnvFn, endpoints: Endpoints) -> Self {
        Self {
            env,
            endpoints,
            client: OnceLock::new(),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The daemon's chain, on its environment (`getAwsCredentialsProvider`).
    pub fn global() -> Arc<Self> {
        static G: OnceLock<Arc<CredentialProvider>> = OnceLock::new();
        G.get_or_init(|| {
            Arc::new(Self::new(
                Arc::new(|k| std::env::var(k).ok()),
                Endpoints::default(),
            ))
        })
        .clone()
    }

    fn var(&self, k: &str) -> Option<String> {
        (self.env)(k).filter(|v| !v.is_empty())
    }

    fn client(&self) -> Option<Client> {
        self.client.get_or_init(new_client).clone()
    }

    /// Credentials for an S3 URL with `profile` and `region` parameters,
    /// or `None` (anonymous).
    pub async fn get(&self, profile: Option<&str>, region: Option<&str>) -> Option<Credentials> {
        let client = self.client();
        self.get_with(client.as_ref(), profile, region).await
    }

    /// [`CredentialProvider::get`] from synchronous code (on its own
    /// thread and runtime): upstream's `preResolveAwsCredentials` for
    /// `builtin:fetchurl`.
    pub fn get_blocking(&self, profile: Option<&str>, region: Option<&str>) -> Option<Credentials> {
        std::thread::scope(|s| {
            s.spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .ok()?;
                // A client of this runtime: connections must not outlive it.
                let client = new_client();
                rt.block_on(self.get_with(client.as_ref(), profile, region))
            })
            .join()
            .ok()
            .flatten()
        })
    }

    async fn get_with(
        &self,
        client: Option<&Client>,
        profile: Option<&str>,
        region: Option<&str>,
    ) -> Option<Credentials> {
        // 1. Environment.
        if let (Some(id), Some(secret)) = (
            self.var("AWS_ACCESS_KEY_ID"),
            self.var("AWS_SECRET_ACCESS_KEY"),
        ) {
            debug!("using AWS credentials from the environment");
            return Some(Credentials {
                access_key_id: id,
                secret_access_key: secret,
                session_token: self.var("AWS_SESSION_TOKEN"),
            });
        }
        let name = profile
            .filter(|p| !p.is_empty())
            .map(str::to_owned)
            .or_else(|| self.var("AWS_PROFILE"))
            .unwrap_or_else(|| "default".to_owned());
        let prof = self.load_profile(&name);
        // 2. SSO: not implemented.
        if prof.contains_key("sso_session") || prof.contains_key("sso_start_url") {
            warn_once("sso", || {
                format!("AWS profile '{name}' uses SSO, which ekabuild does not support")
            });
        }
        // 3. Profile.
        let has_role = prof.contains_key("role_arn")
            && (prof.contains_key("source_profile") || prof.contains_key("credential_source"));
        if has_role {
            warn_once("role", || {
                format!(
                    "AWS profile '{name}' assumes a role (role_arn with source_profile or \
                     credential_source), which ekabuild does not support"
                )
            });
        } else if let (Some(id), Some(secret)) = (
            prof.get("aws_access_key_id").filter(|v| !v.is_empty()),
            prof.get("aws_secret_access_key").filter(|v| !v.is_empty()),
        ) {
            debug!("using AWS credentials of profile '{name}'");
            return Some(Credentials {
                access_key_id: id.clone(),
                secret_access_key: secret.clone(),
                session_token: prof
                    .get("aws_session_token")
                    .filter(|v| !v.is_empty())
                    .cloned(),
            });
        }
        // 4.–6. The network providers, cached.
        let key = (name.clone(), region.unwrap_or("").to_owned());
        if let Some((c, until)) = self.cache.lock().get(&key)
            && Instant::now() < *until
        {
            return c.clone();
        }
        let client = client?;
        let found = self.network(client, &prof, region).await;
        let now_sys = SystemTime::now();
        let ttl = match &found {
            Some((_, Some(exp))) => exp
                .duration_since(now_sys)
                .ok()
                .and_then(|d| d.checked_sub(EXPIRY_MARGIN))
                .unwrap_or(Duration::ZERO),
            _ => NETWORK_TTL,
        };
        let creds = found.map(|(c, _)| c);
        self.cache
            .lock()
            .insert(key, (creds.clone(), Instant::now() + ttl));
        if creds.is_none() {
            debug!("no AWS credentials found; S3 requests are anonymous");
        }
        creds
    }

    /// STS web identity, ECS, IMDS.
    async fn network(
        &self,
        client: &Client,
        prof: &HashMap<String, String>,
        region: Option<&str>,
    ) -> Option<(Credentials, Option<SystemTime>)> {
        let token_file = self
            .var("AWS_WEB_IDENTITY_TOKEN_FILE")
            .or_else(|| prof.get("web_identity_token_file").cloned());
        let role = self
            .var("AWS_ROLE_ARN")
            .or_else(|| prof.get("role_arn").cloned());
        if let (Some(token_file), Some(role)) = (token_file, role) {
            let session = self
                .var("AWS_ROLE_SESSION_NAME")
                .or_else(|| prof.get("role_session_name").cloned())
                .unwrap_or_else(|| {
                    let t = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_nanos());
                    format!("ekabuild-{t}")
                });
            let sts_region = self
                .var("AWS_REGION")
                .or_else(|| self.var("AWS_DEFAULT_REGION"))
                .or_else(|| region.filter(|r| !r.is_empty()).map(str::to_owned))
                .or_else(|| prof.get("region").cloned());
            match self
                .web_identity(client, &token_file, &role, &session, sts_region.as_deref())
                .await
            {
                Ok(c) => return Some(c),
                Err(e) => warn!("AWS STS web identity credentials: {e}"),
            }
        }
        let ecs_uri = match (
            self.var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"),
            self.var("AWS_CONTAINER_CREDENTIALS_FULL_URI"),
        ) {
            (Some(rel), _) => Some(format!("{}{rel}", self.endpoints.ecs)),
            (None, Some(full)) => Some(full),
            (None, None) => None,
        };
        if let Some(uri) = ecs_uri {
            let token = self
                .var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
                .and_then(|f| std::fs::read_to_string(f).ok())
                .map(|t| t.trim().to_owned())
                .or_else(|| self.var("AWS_CONTAINER_AUTHORIZATION_TOKEN"));
            return match self.ecs(client, &uri, token.as_deref()).await {
                Ok(c) => Some(c),
                Err(e) => {
                    warn!("AWS ECS container credentials: {e}");
                    None
                }
            };
        }
        if self
            .var("AWS_EC2_METADATA_DISABLED")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        {
            return None;
        }
        let imds = self
            .var("AWS_EC2_METADATA_SERVICE_ENDPOINT")
            .unwrap_or_else(|| self.endpoints.imds.clone());
        match self.imds(client, imds.trim_end_matches('/')).await {
            Ok(c) => Some(c),
            Err(e) => {
                debug!("AWS IMDS credentials: {e}");
                None
            }
        }
    }

    async fn web_identity(
        &self,
        client: &Client,
        token_file: &str,
        role: &str,
        session: &str,
        region: Option<&str>,
    ) -> Result<(Credentials, Option<SystemTime>), String> {
        let token = std::fs::read_to_string(token_file)
            .map_err(|e| format!("reading '{token_file}': {e}"))?;
        let endpoint = match (&self.endpoints.sts, region) {
            (Some(e), _) => e.clone(),
            (None, Some(r)) if r.starts_with("cn-") => format!("https://sts.{r}.amazonaws.com.cn"),
            (None, Some(r)) => format!("https://sts.{r}.amazonaws.com"),
            (None, None) => return Err("no region for STS".to_owned()),
        };
        let enc = |s: &str| super::sigv4::uri_encode(s.as_bytes(), false);
        let body = format!(
            "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&RoleSessionName={}\
             &WebIdentityToken={}",
            enc(role),
            enc(session),
            enc(token.trim())
        );
        let resp = client
            .post(format!("{}/", endpoint.trim_end_matches('/')))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!(
                "HTTP {}: {}",
                status.as_u16(),
                xml_tag(&text, "Message").unwrap_or_default()
            ));
        }
        let get = |t: &str| xml_tag(&text, t).ok_or_else(|| format!("no <{t}> in the response"));
        Ok((
            Credentials {
                access_key_id: get("AccessKeyId")?,
                secret_access_key: get("SecretAccessKey")?,
                session_token: Some(get("SessionToken")?),
            },
            xml_tag(&text, "Expiration").and_then(|e| parse_iso8601(&e)),
        ))
    }

    async fn ecs(
        &self,
        client: &Client,
        uri: &str,
        token: Option<&str>,
    ) -> Result<(Credentials, Option<SystemTime>), String> {
        let mut req = client.get(uri);
        if let Some(t) = token {
            req = req.header("authorization", t);
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status().as_u16()));
        }
        json_credentials(&resp.text().await.map_err(|e| e.to_string())?)
    }

    async fn imds(
        &self,
        client: &Client,
        base: &str,
    ) -> Result<(Credentials, Option<SystemTime>), String> {
        let token = client
            .put(format!("{base}/latest/api/token"))
            .header("x-aws-ec2-metadata-token-ttl-seconds", "21600")
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        // IMDSv2, else (the token request is refused) IMDSv1.
        let token = if token.status().is_success() {
            Some(token.text().await.map_err(|e| e.to_string())?)
        } else {
            None
        };
        let get = |path: String| {
            let mut r = client
                .get(format!("{base}{path}"))
                .timeout(Duration::from_secs(2));
            if let Some(t) = &token {
                r = r.header("x-aws-ec2-metadata-token", t.trim());
            }
            async move {
                let resp = r.send().await.map_err(|e| e.to_string())?;
                if !resp.status().is_success() {
                    return Err(format!("HTTP {}", resp.status().as_u16()));
                }
                resp.text().await.map_err(|e| e.to_string())
            }
        };
        let roles = get("/latest/meta-data/iam/security-credentials/".to_owned()).await?;
        let role = roles
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .ok_or("no instance profile role")?
            .to_owned();
        let body = get(format!("/latest/meta-data/iam/security-credentials/{role}")).await?;
        json_credentials(&body)
    }

    /// The merged properties of profile `name` from the config and
    /// credentials files (keys lower case).
    fn load_profile(&self, name: &str) -> HashMap<String, String> {
        let home = self.var("HOME");
        let path = |var: &str, default: &str| -> Option<PathBuf> {
            match self.var(var) {
                Some(p) => Some(expand_home(&p, home.as_deref())),
                None => home.as_ref().map(|h| PathBuf::from(h).join(default)),
            }
        };
        let mut out = HashMap::new();
        if let Some(text) =
            path("AWS_CONFIG_FILE", ".aws/config").and_then(|p| std::fs::read_to_string(p).ok())
        {
            out.extend(ini_profile(&text, name, true));
        }
        if let Some(text) = path("AWS_SHARED_CREDENTIALS_FILE", ".aws/credentials")
            .and_then(|p| std::fs::read_to_string(p).ok())
        {
            out.extend(ini_profile(&text, name, false));
        }
        out
    }
}

fn new_client() -> Option<Client> {
    // Link-local and STS endpoints: no proxies, as aws-c-http.
    Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(1))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| warn!("cannot create the AWS credentials HTTP client: {e}"))
        .ok()
}

fn warn_once(what: &'static str, msg: impl FnOnce() -> String) {
    static SEEN: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    let mut s = SEEN.lock();
    if !s.contains(&what) {
        s.push(what);
        warn!("{}", msg());
    }
}

fn expand_home(p: &str, home: Option<&str>) -> PathBuf {
    match (p.strip_prefix("~/"), home) {
        (Some(rest), Some(h)) => PathBuf::from(h).join(rest),
        _ => PathBuf::from(p),
    }
}

/// The properties of profile `name` in an AWS shared config
/// (`config == true`: `[default]` or `[profile <name>]`) or credentials
/// file (`[<name>]`). Comments start with `#` or `;`; indented lines are
/// sub-properties and ignored.
pub fn ini_profile(text: &str, name: &str, config: bool) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with([' ', '\t']) && !line.trim().is_empty() {
            continue;
        }
        let l = line.trim();
        if l.is_empty() || l.starts_with(['#', ';']) {
            continue;
        }
        if let Some(sec) = l.strip_prefix('[') {
            let sec = sec.split(']').next().unwrap_or("").trim();
            let sec_name = if config {
                match sec.strip_prefix("profile") {
                    Some(rest) if rest.starts_with([' ', '\t']) => Some(rest.trim()),
                    _ if sec == "default" => Some("default"),
                    _ => None,
                }
            } else {
                Some(sec)
            };
            inside = sec_name == Some(name);
            continue;
        }
        if !inside {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            // An inline comment needs whitespace before it.
            let v = v.trim();
            let v = match v.find([' ', '\t']) {
                Some(i) if v[i..].trim_start().starts_with(['#', ';']) => &v[..i],
                _ => v,
            };
            out.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    out
}

/// The text of the first `<tag>…</tag>`.
fn xml_tag(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;
    Some(
        text[start..end]
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .trim()
            .to_owned(),
    )
}

/// ECS/IMDS JSON: `AccessKeyId`, `SecretAccessKey`, `Token`, `Expiration`.
fn json_credentials(body: &str) -> Result<(Credentials, Option<SystemTime>), String> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("invalid credentials JSON: {e}"))?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).filter(|x| !x.is_empty());
    let (Some(id), Some(secret)) = (s("AccessKeyId"), s("SecretAccessKey")) else {
        return Err("credentials JSON without AccessKeyId/SecretAccessKey".to_owned());
    };
    Ok((
        Credentials {
            access_key_id: id.to_owned(),
            secret_access_key: secret.to_owned(),
            session_token: s("Token").map(str::to_owned),
        },
        s("Expiration").and_then(parse_iso8601),
    ))
}

/// `YYYY-MM-DDTHH:MM:SS…` (UTC) to a time.
pub fn parse_iso8601(s: &str) -> Option<SystemTime> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<u32>().ok();
    let (y, mo, d, h, mi, se) = (
        n(0..4)?,
        n(5..7)?,
        n(8..10)?,
        n(11..13)?,
        n(14..16)?,
        n(17..19)?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let days = super::sigv4::days_from_civil(i64::from(y), mo, d);
    let secs = days * 86_400 + i64::from(h * 3600 + mi * 60 + se);
    u64::try_from(secs)
        .ok()
        .map(|s| UNIX_EPOCH + Duration::from_secs(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap as Map;

    fn provider(vars: &[(&str, &str)]) -> CredentialProvider {
        let m: Map<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        CredentialProvider::new(
            Arc::new(move |k| m.get(k).cloned()),
            Endpoints {
                // Nothing listens there: the network providers fail fast.
                imds: "http://127.0.0.1:9".to_owned(),
                ecs: "http://127.0.0.1:9".to_owned(),
                sts: Some("http://127.0.0.1:9".to_owned()),
            },
        )
    }

    fn creds(id: &str, secret: &str, token: Option<&str>) -> Credentials {
        Credentials {
            access_key_id: id.into(),
            secret_access_key: secret.into(),
            session_token: token.map(Into::into),
        }
    }

    #[test]
    fn ini() {
        let config = "\
# comment
[default]
region = eu-west-1
aws_access_key_id = CFGDEF

[profile p]
aws_access_key_id=CFGP ; inline
s3 =
  max_concurrent_requests = 20
aws_secret_access_key = x#y
[p2]
aws_access_key_id = NOT_A_CONFIG_PROFILE
";
        let d = ini_profile(config, "default", true);
        assert_eq!(d.get("region").map(String::as_str), Some("eu-west-1"));
        let p = ini_profile(config, "p", true);
        assert_eq!(p.get("aws_access_key_id").map(String::as_str), Some("CFGP"));
        assert_eq!(
            p.get("aws_secret_access_key").map(String::as_str),
            Some("x#y")
        );
        assert!(!p.contains_key("max_concurrent_requests"));
        assert!(ini_profile(config, "p2", true).is_empty());
        let creds_file = "[p]\nAWS_Access_Key_Id = K\n[profile q]\nx = 1\n";
        assert_eq!(
            ini_profile(creds_file, "p", false)
                .get("aws_access_key_id")
                .map(String::as_str),
            Some("K")
        );
        assert!(ini_profile(creds_file, "q", false).is_empty());
    }

    #[test]
    fn chain_order() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_str().unwrap().to_owned();
        std::fs::create_dir(dir.path().join(".aws")).unwrap();
        std::fs::write(
            dir.path().join(".aws/credentials"),
            "[default]\naws_access_key_id = DEF\naws_secret_access_key = DEFS\n\
             [named]\naws_access_key_id = N\naws_secret_access_key = NS\naws_session_token = NT\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join(".aws/config"),
            "[profile fromcfg]\naws_access_key_id = C\naws_secret_access_key = CS\n\
             [profile named]\naws_access_key_id = IGNORED\n\
             [profile role]\nrole_arn = arn:aws:iam::1:role/r\nsource_profile = default\n",
        )
        .unwrap();
        let off = ("AWS_EC2_METADATA_DISABLED", "true");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let get = |p: &CredentialProvider, prof: Option<&str>| rt.block_on(p.get(prof, None));

        // The environment wins, whatever the profile.
        let p = provider(&[
            ("HOME", &home),
            ("AWS_ACCESS_KEY_ID", "E"),
            ("AWS_SECRET_ACCESS_KEY", "ES"),
            ("AWS_SESSION_TOKEN", "ET"),
            off,
        ]);
        assert_eq!(get(&p, Some("named")), Some(creds("E", "ES", Some("ET"))));
        // Half the environment is ignored.
        let p = provider(&[("HOME", &home), ("AWS_ACCESS_KEY_ID", "E"), off]);
        assert_eq!(get(&p, None), Some(creds("DEF", "DEFS", None)));
        // The URL's profile, else AWS_PROFILE, else default; credentials
        // file over config file.
        let p = provider(&[("HOME", &home), ("AWS_PROFILE", "fromcfg"), off]);
        assert_eq!(get(&p, None), Some(creds("C", "CS", None)));
        assert_eq!(get(&p, Some("named")), Some(creds("N", "NS", Some("NT"))));
        // Role assumption is not supported: nothing (anonymous).
        assert_eq!(get(&p, Some("role")), None);
        assert_eq!(get(&p, Some("missing")), None);
        // Files named by the environment.
        let alt = dir.path().join("alt");
        std::fs::write(
            &alt,
            "[default]\naws_access_key_id=A\naws_secret_access_key=AS\n",
        )
        .unwrap();
        let p = provider(&[
            ("HOME", &home),
            ("AWS_SHARED_CREDENTIALS_FILE", alt.to_str().unwrap()),
            ("AWS_CONFIG_FILE", "/nonexistent"),
            off,
        ]);
        assert_eq!(get(&p, None), Some(creds("A", "AS", None)));
        // No HOME, nothing else: anonymous.
        let p = provider(&[off]);
        assert_eq!(get(&p, None), None);
        // The blocking form.
        let p = provider(&[("HOME", &home), off]);
        assert_eq!(
            p.get_blocking(Some("named"), None),
            Some(creds("N", "NS", Some("NT")))
        );
    }

    /// A one-route-per-request HTTP server; returns its base URL and the
    /// requests it saw (request line, headers, body).
    async fn serve(routes: Vec<(&'static str, u16, String)>) -> (String, Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(i) = text.find("\r\n\r\n") {
                        let len = text[..i]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if buf.len() >= i + 4 + len {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                seen2.lock().push(text.clone());
                let line = text.lines().next().unwrap_or("").to_owned();
                let (code, body) = routes
                    .iter()
                    .find(|(p, _, _)| line.starts_with(p))
                    .map_or((404, String::new()), |(_, c, b)| (*c, b.clone()));
                let resp = format!(
                    "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://{addr}"), seen)
    }

    const JSON: &str = r#"{"Code":"Success","AccessKeyId":"IK","SecretAccessKey":"IS","Token":"IT","Expiration":"2999-01-01T00:00:00Z"}"#;

    #[tokio::test]
    async fn imds_v2_and_v1() {
        let (base, seen) = serve(vec![
            ("PUT /latest/api/token", 200, "TOKEN".into()),
            (
                "GET /latest/meta-data/iam/security-credentials/ ",
                200,
                "myrole\n".into(),
            ),
            (
                "GET /latest/meta-data/iam/security-credentials/myrole",
                200,
                JSON.into(),
            ),
        ])
        .await;
        let p = provider(&[("AWS_EC2_METADATA_SERVICE_ENDPOINT", &base)]);
        assert_eq!(p.get(None, None).await, Some(creds("IK", "IS", Some("IT"))));
        let reqs = seen.lock().clone();
        assert_eq!(reqs.len(), 3);
        assert!(
            reqs[0]
                .to_ascii_lowercase()
                .contains("x-aws-ec2-metadata-token-ttl-seconds: 21600")
        );
        assert!(
            reqs[2]
                .to_ascii_lowercase()
                .contains("x-aws-ec2-metadata-token: token")
        );
        // Cached until shortly before it expires.
        assert_eq!(p.get(None, None).await, Some(creds("IK", "IS", Some("IT"))));
        assert_eq!(seen.lock().len(), 3);

        // The token request refused: IMDSv1.
        let (base, seen) = serve(vec![
            ("PUT /latest/api/token", 403, String::new()),
            (
                "GET /latest/meta-data/iam/security-credentials/ ",
                200,
                "r".into(),
            ),
            (
                "GET /latest/meta-data/iam/security-credentials/r",
                200,
                JSON.into(),
            ),
        ])
        .await;
        let p = provider(&[("AWS_EC2_METADATA_SERVICE_ENDPOINT", &base)]);
        assert_eq!(p.get(None, None).await, Some(creds("IK", "IS", Some("IT"))));
        assert!(
            !seen.lock()[2]
                .to_ascii_lowercase()
                .contains("x-aws-ec2-metadata-token:")
        );
    }

    #[tokio::test]
    async fn ecs_and_web_identity() {
        let (base, seen) = serve(vec![("GET /creds", 200, JSON.into())]).await;
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("tok");
        std::fs::write(&tok, "SECRET-TOKEN\n").unwrap();
        let p = provider(&[
            (
                "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                &format!("{base}/creds"),
            ),
            (
                "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
                tok.to_str().unwrap(),
            ),
        ]);
        assert_eq!(p.get(None, None).await, Some(creds("IK", "IS", Some("IT"))));
        assert!(seen.lock()[0].contains("authorization: SECRET-TOKEN"));

        let sts = "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult>\
                   <Credentials><AccessKeyId>WK</AccessKeyId><SecretAccessKey>WS</SecretAccessKey>\
                   <SessionToken>W&amp;T</SessionToken><Expiration>2999-01-01T00:00:00Z</Expiration>\
                   </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>";
        let (base, seen) = serve(vec![("POST / ", 200, sts.into())]).await;
        let m: Map<String, String> = [
            ("AWS_WEB_IDENTITY_TOKEN_FILE", tok.to_str().unwrap()),
            ("AWS_ROLE_ARN", "arn:aws:iam::1:role/r"),
            ("AWS_ROLE_SESSION_NAME", "s"),
            ("AWS_EC2_METADATA_DISABLED", "true"),
        ]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
        let p = CredentialProvider::new(
            Arc::new(move |k| m.get(k).cloned()),
            Endpoints {
                sts: Some(base),
                ..Endpoints::default()
            },
        );
        assert_eq!(
            p.get(None, Some("eu-west-1")).await,
            Some(creds("WK", "WS", Some("W&T")))
        );
        let req = seen.lock()[0].clone();
        assert!(req.contains(
            "Action=AssumeRoleWithWebIdentity&Version=2011-06-15\
             &RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fr&RoleSessionName=s\
             &WebIdentityToken=SECRET-TOKEN"
        ));
    }

    #[test]
    fn iso8601() {
        assert_eq!(
            parse_iso8601("2015-08-30T12:36:00Z"),
            Some(UNIX_EPOCH + Duration::from_secs(1_440_938_160))
        );
        assert_eq!(
            parse_iso8601("2015-08-30T12:36:00.000+00:00"),
            Some(UNIX_EPOCH + Duration::from_secs(1_440_938_160))
        );
        assert_eq!(parse_iso8601("2015-13-30T12:36:00Z"), None);
        assert_eq!(parse_iso8601("garbage"), None);
    }
}
