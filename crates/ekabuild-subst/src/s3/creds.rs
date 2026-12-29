//! AWS credentials, resolved as upstream's provider chain
//! (`nix:src/libstore/aws-creds.cc`, `createProviderForProfile`, on
//! aws-c-auth 1.0.0, the version the pin links): **environment → SSO →
//! profile → STS web identity → ECS → IMDS**, the first that yields
//! credentials wins; none means an anonymous (unsigned) request
//! (`maybeGetCredentials`).
//!
//! The profile is the URL's `profile`, else `AWS_PROFILE`, else `default`
//! (`aws_get_profile_name`). Files: the shared config file
//! (`AWS_CONFIG_FILE`, default `~/.aws/config`; sections `[default]`,
//! `[profile <name>]` (which supersedes `[default]` for `default`),
//! `[sso-session <name>]`, `[services <name>]`) and the shared credentials
//! file (`AWS_SHARED_CREDENTIALS_FILE`, default `~/.aws/credentials`,
//! sections `[<name>]`), merged per profile, the credentials file winning
//! per key. Indented lines under an empty-valued key are its
//! sub-properties (`services` sections); other indented lines continue a
//! value. `~` is the daemon's `HOME`.
//!
//! - **Environment:** `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (both
//!   non-empty), `AWS_SESSION_TOKEN`. Used whatever the `profile`.
//! - **SSO** (`credentials_provider_sso.c`, config file only): a profile
//!   with `sso_account_id` and `sso_role_name`, and either `sso_session`
//!   naming an `[sso-session]` with `sso_region` and `sso_start_url` (the
//!   profile's own `sso_region`/`sso_start_url`, if set, must agree), or
//!   the legacy `sso_start_url` and `sso_region` in the profile. The token
//!   is read per request from `~/.aws/sso/cache/<sha1>.json` (SHA-1 hex of
//!   the session name, or of the start URL for legacy profiles; written by
//!   `aws sso login`; `accessToken`, `expiresAt`; an expired token fails
//!   the provider: it is not refreshed, as upstream) and exchanged with
//!   `GET /federation/credentials?account_id=…&role_name=…` (header
//!   `x-amz-sso_bearer_token`) at `portal.sso.<sso_region>.amazonaws.com`.
//! - **Profile** (`credentials_provider_profile.c`): in this order,
//!   - `role_arn` (in the profile asked for, or in a source profile without
//!     static keys): `sts:AssumeRole` (`credentials_provider_sts.c`),
//!     signed with SigV4 for service `sts` with the credentials of
//!     `source_profile` (itself resolved by these rules, so chains of
//!     roles work; a cycle fails, except a profile that names itself and
//!     has static keys), else of `credential_source` (`Environment`,
//!     `Ec2InstanceMetadata`, `EcsContainer`, any case), else, with
//!     `web_identity_token_file`, `AssumeRoleWithWebIdentity` instead.
//!     `role_session_name` (at most 64 bytes, default
//!     `aws-common-runtime-profile-config-<pid>`), `external_id`;
//!     `DurationSeconds=900` always (upstream never reads the profile's
//!     `duration_seconds`), and the credentials count as expiring 900 s
//!     after the call. The STS region is `AWS_REGION`, else
//!     `AWS_DEFAULT_REGION`, else the profile's `region`, else the global
//!     `sts.amazonaws.com` in `us-east-1`. Server errors are retried three
//!     times; client (4xx) errors are not;
//!   - `credential_process` (when the profile has no static keys): run
//!     with `/bin/sh -c '<command> 2> /dev/null'`; its standard output is
//!     JSON with `AccessKeyId`, `SecretAccessKey`, optional
//!     `SessionToken` and `Expiration`;
//!   - static `aws_access_key_id`, `aws_secret_access_key`,
//!     `aws_session_token`.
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
//!   `AWS_EC2_METADATA_DISABLED=true` (ekabuild's: upstream's custom chain
//!   does not read it). `AWS_EC2_METADATA_SERVICE_ENDPOINT` moves it (as
//!   the AWS SDKs read it).
//!
//! STS and SSO endpoints follow `aws_credentials_provider_construct_endpoint`:
//! `AWS_ENDPOINT_URL_STS` (`_SSO`), else `AWS_ENDPOINT_URL`, else the
//! profile's `services` section's `sts`/`sso` `endpoint_url`, else the
//! profile's `endpoint_url`, else the regional name (`amazonaws.com`,
//! `amazonaws.com.cn` for `cn-` regions, and the ISO partitions). A bare
//! host name is reached over HTTPS as upstream; an override with a scheme
//! (`http://127.0.0.1:9000`) is used as given (upstream would take the
//! whole URL for a host name and fail).
//!
//! Upstream calls its providers on every request. Here, static
//! credentials (environment, files) are read for every request too, so
//! rotated files take effect at once; credentials from STS, SSO, a
//! `credential_process` with an `Expiration`, ECS and IMDS are cached
//! until five minutes before they expire; for the web identity, ECS and
//! IMDS part of the chain, finding nothing is remembered for five
//! minutes, so a host without IMDS pays its connect timeout once per
//! period, not per request.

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
    /// STS; `None`: the endpoint overrides, else
    /// `https://sts.<region>.amazonaws.com`.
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
/// `aws_sts_assume_role_default_duration_secs`: the duration of every
/// role assumed from a profile.
const ASSUME_ROLE_SECS: u64 = 900;

type CacheEntry = (Option<Credentials>, Instant);
type Found = (Credentials, Option<SystemTime>);

/// The credential provider chain (`AwsCredentialProvider`).
pub struct CredentialProvider {
    env: EnvFn,
    endpoints: Endpoints,
    client: OnceLock<Option<Client>>,
    /// (profile, region) -> (credentials or none, valid until): the web
    /// identity, ECS and IMDS part of the chain.
    cache: Mutex<HashMap<(String, String), CacheEntry>>,
    /// SSO, assumed roles and `credential_process` results with an
    /// expiry, by what produced them (positive only).
    memo: Mutex<HashMap<String, (Credentials, Instant)>>,
}

impl fmt::Debug for CredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialProvider")
            .field("endpoints", &self.endpoints)
            .finish_non_exhaustive()
    }
}

/// How a profile yields credentials (`s_credentials_provider_new_profile_internal`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Plan {
    Static(Credentials),
    Process(String),
    /// `credential_source = Environment`.
    Environment,
    /// `credential_source = Ec2InstanceMetadata`.
    Imds,
    /// `credential_source = EcsContainer`.
    Ecs,
    /// `web_identity_token_file` in a `role_arn` profile without a source.
    WebIdentity(Props),
    AssumeRole(Box<AssumeRole>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AssumeRole {
    role_arn: String,
    session_name: String,
    external_id: Option<String>,
    /// The STS URL (`https://sts.amazonaws.com`, …) and signing region.
    endpoint: String,
    region: String,
    source: Plan,
}

/// An SSO profile's parameters (`s_parameters_new`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sso {
    token_file: PathBuf,
    account_id: String,
    role_name: String,
    endpoint: String,
}

impl CredentialProvider {
    /// A chain reading `env` (and the files it names).
    pub fn new(env: EnvFn, endpoints: Endpoints) -> Self {
        Self {
            env,
            endpoints,
            client: OnceLock::new(),
            cache: Mutex::new(HashMap::new()),
            memo: Mutex::new(HashMap::new()),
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
        if let Some(c) = self.env_credentials() {
            debug!("using AWS credentials from the environment");
            return Some(c);
        }
        let name = profile
            .filter(|p| !p.is_empty())
            .map(str::to_owned)
            .or_else(|| self.var("AWS_PROFILE"))
            .unwrap_or_else(|| "default".to_owned());
        let (config, credentials) = self.load_files();
        let merged = merge(config.as_ref(), credentials.as_ref());
        let prof = merged
            .as_ref()
            .and_then(|m| m.profiles.get(&name))
            .cloned()
            .unwrap_or_default();
        // 2. SSO (the config file only).
        if let Some(sso) = config.as_ref().and_then(|c| self.sso_params(c, &name)) {
            match client {
                Some(client) => match self.sso(client, &sso).await {
                    Ok(c) => {
                        debug!("using AWS SSO credentials of profile '{name}'");
                        return Some(c);
                    }
                    Err(e) => warn!("AWS SSO credentials for profile '{name}': {e}"),
                },
                None => debug!("AWS SSO: no HTTP client"),
            }
        }
        // 3. Profile.
        if let Some(merged) = &merged {
            match self.plan(merged, config.as_ref(), &name, &mut Vec::new(), true) {
                Ok(plan) => match self.run_plan(client, &plan).await {
                    Ok((c, _)) => {
                        debug!("using AWS credentials of profile '{name}'");
                        return Some(c);
                    }
                    Err(e) => {
                        if !matches!(plan, Plan::Static(_)) {
                            warn!("AWS credentials of profile '{name}': {e}");
                        }
                    }
                },
                Err(e) => debug!("no AWS profile provider for '{name}': {e}"),
            }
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
        let ttl = match &found {
            Some((_, Some(exp))) => ttl_until(*exp),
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

    /// `aws_credentials_provider_new_environment`.
    fn env_credentials(&self) -> Option<Credentials> {
        let (id, secret) = (
            self.var("AWS_ACCESS_KEY_ID")?,
            self.var("AWS_SECRET_ACCESS_KEY")?,
        );
        Some(Credentials {
            access_key_id: id,
            secret_access_key: secret,
            session_token: self.var("AWS_SESSION_TOKEN"),
        })
    }

    /// STS web identity, ECS, IMDS.
    async fn network(&self, client: &Client, prof: &Props, region: Option<&str>) -> Option<Found> {
        if let Some(r) = self.web_identity_from(client, prof, region).await {
            match r {
                Ok(c) => return Some(c),
                Err(e) => warn!("AWS STS web identity credentials: {e}"),
            }
        }
        if let Some(r) = self.ecs_from_env(client).await {
            return match r {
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
        match self.imds_default(client).await {
            Ok(c) => Some(c),
            Err(e) => {
                debug!("AWS IMDS credentials: {e}");
                None
            }
        }
    }

    /// The STS web identity provider for `prof`, if configured: the
    /// environment first, then the profile's keys.
    async fn web_identity_from(
        &self,
        client: &Client,
        prof: &Props,
        region: Option<&str>,
    ) -> Option<Result<Found, String>> {
        let token_file = self
            .var("AWS_WEB_IDENTITY_TOKEN_FILE")
            .or_else(|| prof.get("web_identity_token_file").cloned())?;
        let role = self
            .var("AWS_ROLE_ARN")
            .or_else(|| prof.get("role_arn").cloned())?;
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
        Some(
            self.web_identity(
                client,
                &token_file,
                &role,
                &session,
                sts_region.as_deref(),
                prof,
            )
            .await,
        )
    }

    async fn web_identity(
        &self,
        client: &Client,
        token_file: &str,
        role: &str,
        session: &str,
        region: Option<&str>,
        prof: &Props,
    ) -> Result<Found, String> {
        let token = std::fs::read_to_string(token_file)
            .map_err(|e| format!("reading '{token_file}': {e}"))?;
        let endpoint = match self
            .endpoint_override("STS", "sts", prof, None)
            .or_else(|| self.endpoints.sts.clone())
        {
            Some(e) => e,
            None => match region {
                Some(r) => format!("https://{}", regional_host("sts", r)),
                None => return Err("no region for STS".to_owned()),
            },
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

    /// The ECS provider from the environment, if configured.
    async fn ecs_from_env(&self, client: &Client) -> Option<Result<Found, String>> {
        let uri = match (
            self.var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"),
            self.var("AWS_CONTAINER_CREDENTIALS_FULL_URI"),
        ) {
            (Some(rel), _) => format!("{}{rel}", self.endpoints.ecs),
            (None, Some(full)) => full,
            (None, None) => return None,
        };
        let token = self
            .var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
            .and_then(|f| std::fs::read_to_string(f).ok())
            .map(|t| t.trim().to_owned())
            .or_else(|| self.var("AWS_CONTAINER_AUTHORIZATION_TOKEN"));
        Some(self.ecs(client, &uri, token.as_deref()).await)
    }

    async fn ecs(&self, client: &Client, uri: &str, token: Option<&str>) -> Result<Found, String> {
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

    async fn imds_default(&self, client: &Client) -> Result<Found, String> {
        let imds = self
            .var("AWS_EC2_METADATA_SERVICE_ENDPOINT")
            .unwrap_or_else(|| self.endpoints.imds.clone());
        self.imds(client, imds.trim_end_matches('/')).await
    }

    async fn imds(&self, client: &Client, base: &str) -> Result<Found, String> {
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

    /// `s_get_override_endpoint`: `AWS_ENDPOINT_URL_<SERVICE>`, else
    /// `AWS_ENDPOINT_URL`, else the profile's `services` section's
    /// `<service>.endpoint_url` (a `services` key ends the search), else
    /// its `endpoint_url`. As a URL (see the module docs).
    fn endpoint_override(
        &self,
        env_name: &str,
        service: &str,
        prof: &Props,
        files: Option<&ProfileFile>,
    ) -> Option<String> {
        let v = self
            .var(&format!("AWS_ENDPOINT_URL_{env_name}"))
            .or_else(|| self.var("AWS_ENDPOINT_URL"))
            .or_else(|| match prof.get("services") {
                Some(s) => files
                    .and_then(|f| f.services.get(s))
                    .and_then(|sec| sec.get(&format!("{service}.endpoint_url")))
                    .cloned(),
                None => prof.get("endpoint_url").cloned(),
            })?;
        Some(as_url(&v))
    }

    /// The SSO parameters of profile `name` in the config file, if it is
    /// an SSO profile (`aws_credentials_provider_new_sso` returns a
    /// provider); else `None` (skipped, as upstream, with a debug line).
    fn sso_params(&self, config: &ProfileFile, name: &str) -> Option<Sso> {
        let prof = config.profiles.get(name)?;
        let (account_id, role_name) = (prof.get("sso_account_id")?, prof.get("sso_role_name")?);
        let fail = |why: &str| {
            debug!("AWS SSO provider skipped for profile '{name}': {why}");
            None
        };
        let (cache_key, region) = match prof.get("sso_session") {
            Some(session) => {
                // `token_provider_sso_session.c`.
                let Some(sec) = config.sso_sessions.get(session) else {
                    return fail("no such sso-session section");
                };
                let (Some(region), Some(start)) = (sec.get("sso_region"), sec.get("sso_start_url"))
                else {
                    return fail("sso-session without sso_region or sso_start_url");
                };
                if prof.get("sso_region").is_some_and(|r| r != region) {
                    return fail("profile & sso-session have different value for sso_region");
                }
                if prof.get("sso_start_url").is_some_and(|u| u != start) {
                    return fail("profile & sso-session have different value for sso_start_url");
                }
                (session.clone(), region.clone())
            }
            None => {
                // `token_provider_sso_profile.c` (legacy).
                let Some(start) = prof.get("sso_start_url") else {
                    return fail("no sso_start_url");
                };
                let Some(region) = prof.get("sso_region") else {
                    return fail("no sso_region");
                };
                (start.clone(), region.clone())
            }
        };
        let Some(home) = self.var("HOME") else {
            return fail("no home directory");
        };
        let token_file = PathBuf::from(home)
            .join(".aws/sso/cache")
            .join(format!("{}.json", sso_cache_name(&cache_key)));
        let endpoint = self
            .endpoint_override("SSO", "sso", prof, Some(config))
            .unwrap_or_else(|| format!("https://{}", regional_host("portal.sso", &region)));
        Some(Sso {
            token_file,
            account_id: account_id.clone(),
            role_name: role_name.clone(),
            endpoint,
        })
    }

    /// `GetRoleCredentials` with the cached SSO token.
    async fn sso(&self, client: &Client, sso: &Sso) -> Result<Credentials, String> {
        let text = std::fs::read_to_string(&sso.token_file)
            .map_err(|e| format!("reading the SSO token '{}': {e}", sso.token_file.display()))?;
        let v: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format!("invalid SSO token file: {e}"))?;
        let token = v
            .get("accessToken")
            .and_then(|t| t.as_str())
            .ok_or("no accessToken in the SSO token file")?;
        let expires = v
            .get("expiresAt")
            .and_then(|t| t.as_str())
            .and_then(parse_iso8601)
            .ok_or("no valid expiresAt in the SSO token file")?;
        if expires <= SystemTime::now() {
            return Err("the SSO token has expired (run `aws sso login`)".to_owned());
        }
        let key = format!(
            "sso\0{}\0{}\0{}\0{}\0{token}",
            sso.token_file.display(),
            sso.account_id,
            sso.role_name,
            sso.endpoint
        );
        if let Some(c) = self.memoized(&key) {
            return Ok(c);
        }
        let enc = |s: &str| super::sigv4::uri_encode(s.as_bytes(), false);
        let url = format!(
            "{}/federation/credentials?account_id={}&role_name={}",
            sso.endpoint.trim_end_matches('/'),
            enc(&sso.account_id),
            enc(&sso.role_name)
        );
        let resp = client
            .get(url)
            .header("x-amz-sso_bearer_token", token)
            .header("user-agent", "aws-sdk-crt/sso-credentials-provider")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        let body = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("GetRoleCredentials: HTTP {}", status.as_u16()));
        }
        let v: serde_json::Value =
            serde_json::from_str(&body).map_err(|e| format!("invalid SSO response: {e}"))?;
        let rc = v.get("roleCredentials").ok_or("no roleCredentials")?;
        let s = |k: &str| {
            rc.get(k)
                .and_then(|x| x.as_str())
                .filter(|x| !x.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| format!("no {k} in roleCredentials"))
        };
        let c = Credentials {
            access_key_id: s("accessKeyId")?,
            secret_access_key: s("secretAccessKey")?,
            session_token: Some(s("sessionToken")?),
        };
        let exp = rc
            .get("expiration")
            .and_then(serde_json::Value::as_u64)
            .ok_or("no expiration in roleCredentials")?;
        self.memoize(key, &c, UNIX_EPOCH + Duration::from_millis(exp));
        Ok(c)
    }

    /// The profile provider of `name` (`s_credentials_provider_new_profile_internal`):
    /// `Err` where upstream creates none (the chain skips it). `seen` is
    /// the source-profile chain so far; `first` is the profile asked for.
    fn plan(
        &self,
        files: &ProfileFile,
        config: Option<&ProfileFile>,
        name: &str,
        seen: &mut Vec<String>,
        first: bool,
    ) -> Result<Plan, String> {
        let prof = files
            .profiles
            .get(name)
            .ok_or_else(|| format!("profile '{name}' not found"))?;
        let has_keys =
            prof.contains_key("aws_access_key_id") || prof.contains_key("aws_secret_access_key");
        if seen.iter().any(|s| s == name) && (seen.len() > 1 || !has_keys) {
            return Err(format!(
                "a cycle in source_profile: {} -> {name}",
                seen.join(" -> ")
            ));
        }
        seen.push(name.to_owned());
        if let Some(role_arn) = prof.get("role_arn").filter(|_| first || !has_keys) {
            let session_name = match prof.get("role_session_name") {
                Some(s) => truncate(s, 64),
                None => format!("aws-common-runtime-profile-config-{}", std::process::id()),
            };
            // `s_resolve_endpoint`: the profile asked for comes from the
            // config file alone; a source profile from the merged files.
            let region_files = if first { config } else { Some(files) };
            let rprof = region_files
                .and_then(|f| f.profiles.get(name))
                .cloned()
                .unwrap_or_default();
            let region = self
                .var("AWS_REGION")
                .or_else(|| self.var("AWS_DEFAULT_REGION"))
                .or_else(|| rprof.get("region").cloned());
            let overridden = self.endpoint_override("STS", "sts", &rprof, region_files);
            let injected = overridden
                .is_none()
                .then(|| self.endpoints.sts.clone())
                .flatten();
            let (endpoint, region) = match (overridden, region) {
                (Some(e), Some(r)) => (e, r),
                (Some(_), None) => {
                    return Err(
                        "Region must be configured if the endpoint_override is configured"
                            .to_owned(),
                    );
                }
                (None, Some(r)) => (format!("https://{}", regional_host("sts", &r)), r),
                (None, None) => (
                    "https://sts.amazonaws.com".to_owned(),
                    "us-east-1".to_owned(),
                ),
            };
            // Tests move the constructed endpoint.
            let endpoint = injected.unwrap_or(endpoint);
            let source = if let Some(src) = prof.get("source_profile") {
                self.plan(files, config, src, seen, false)?
            } else if let Some(cs) = prof.get("credential_source") {
                match cs.to_ascii_lowercase().as_str() {
                    "ec2instancemetadata" => Plan::Imds,
                    "environment" => Plan::Environment,
                    "ecscontainer" => Plan::Ecs,
                    _ => return Err(format!("invalid credential_source '{cs}'")),
                }
            } else if prof.contains_key("web_identity_token_file") {
                return Ok(Plan::WebIdentity(prof.clone()));
            } else {
                return Err(format!(
                    "profile '{name}' has role_arn but no source_profile, credential_source \
                     or web_identity_token_file"
                ));
            };
            return Ok(Plan::AssumeRole(Box::new(AssumeRole {
                role_arn: role_arn.clone(),
                session_name,
                external_id: prof.get("external_id").cloned(),
                endpoint,
                region,
                source,
            })));
        }
        if let Some(cmd) = prof.get("credential_process").filter(|_| !has_keys) {
            return Ok(Plan::Process(cmd.clone()));
        }
        // `aws_credentials_new_from_profile`.
        match (
            prof.get("aws_access_key_id").filter(|v| !v.is_empty()),
            prof.get("aws_secret_access_key").filter(|v| !v.is_empty()),
        ) {
            (Some(id), Some(secret)) => Ok(Plan::Static(Credentials {
                access_key_id: id.clone(),
                secret_access_key: secret.clone(),
                session_token: prof
                    .get("aws_session_token")
                    .filter(|v| !v.is_empty())
                    .cloned(),
            })),
            _ => Err(format!("profile '{name}' has no credentials")),
        }
    }

    /// Runs a [`Plan`].
    fn run_plan<'a>(
        &'a self,
        client: Option<&'a Client>,
        plan: &'a Plan,
    ) -> futures::future::BoxFuture<'a, Result<Found, String>> {
        Box::pin(async move {
            let need = || client.ok_or_else(|| "no HTTP client".to_owned());
            match plan {
                Plan::Static(c) => Ok((c.clone(), None)),
                Plan::Environment => self
                    .env_credentials()
                    .map(|c| (c, None))
                    .ok_or_else(|| "no credentials in the environment".to_owned()),
                Plan::Imds => self.imds_default(need()?).await,
                Plan::Ecs => self
                    .ecs_from_env(need()?)
                    .await
                    .unwrap_or_else(|| Err("no ECS container credentials configured".to_owned())),
                Plan::WebIdentity(prof) => self
                    .web_identity_from(need()?, prof, None)
                    .await
                    .unwrap_or_else(|| Err("no web identity token or role".to_owned())),
                Plan::Process(cmd) => self.process(cmd).await,
                Plan::AssumeRole(r) => {
                    let (source, _) = self.run_plan(client, &r.source).await?;
                    self.assume_role(need()?, r, &source).await
                }
            }
        })
    }

    /// `credential_process` (`credentials_provider_process.c`).
    async fn process(&self, cmd: &str) -> Result<Found, String> {
        let key = format!("process\0{cmd}");
        if let Some(c) = self.memoized(&key) {
            return Ok((c, None));
        }
        let out = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(format!("{cmd} 2> /dev/null"))
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| "credential_process timed out".to_owned())?
        .map_err(|e| format!("running credential_process: {e}"))?;
        if !out.status.success() || out.stdout.is_empty() {
            return Err(format!("credential_process failed ({})", out.status));
        }
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|_| {
            // The output is not logged: it may hold secrets.
            "credential_process printed invalid JSON".to_owned()
        })?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).filter(|x| !x.is_empty());
        let (Some(id), Some(secret)) = (s("AccessKeyId"), s("SecretAccessKey")) else {
            return Err("credential_process output without AccessKeyId/SecretAccessKey".to_owned());
        };
        let c = Credentials {
            access_key_id: id.to_owned(),
            secret_access_key: secret.to_owned(),
            session_token: s("SessionToken").map(str::to_owned),
        };
        let exp = s("Expiration").and_then(parse_iso8601);
        if let Some(exp) = exp {
            self.memoize(key, &c, exp);
        }
        Ok((c, exp))
    }

    /// `sts:AssumeRole` signed with `source` (`credentials_provider_sts.c`).
    async fn assume_role(
        &self,
        client: &Client,
        r: &AssumeRole,
        source: &Credentials,
    ) -> Result<Found, String> {
        let key = format!(
            "sts\0{}\0{}\0{:?}\0{}\0{}",
            r.role_arn, r.session_name, r.external_id, r.endpoint, source.access_key_id
        );
        if let Some(c) = self.memoized(&key) {
            return Ok((c, None));
        }
        let enc = |s: &str| super::sigv4::uri_encode(s.as_bytes(), false);
        let mut body = format!(
            "Version=2011-06-15&Action=AssumeRole&RoleArn={}&RoleSessionName={}",
            enc(&r.role_arn),
            enc(&r.session_name)
        );
        if let Some(x) = &r.external_id {
            body.push_str(&format!("&ExternalId={}", enc(x)));
        }
        body.push_str(&format!("&DurationSeconds={ASSUME_ROLE_SECS}"));
        let url = reqwest::Url::parse(&format!("{}/", r.endpoint.trim_end_matches('/')))
            .map_err(|e| format!("invalid STS endpoint '{}': {e}", r.endpoint))?;
        let mut delay = Duration::from_millis(100);
        let mut attempt = 0;
        loop {
            attempt += 1;
            let now = SystemTime::now();
            let date = super::sigv4::amz_date(now);
            let mut headers = vec![
                (
                    "content-type".to_owned(),
                    "application/x-www-form-urlencoded".to_owned(),
                ),
                ("x-amz-date".to_owned(), date.clone()),
            ];
            if let Some(t) = &source.session_token {
                headers.push(("x-amz-security-token".to_owned(), t.clone()));
            }
            let payload = super::sigv4::sha256_hex(body.as_bytes());
            let auth = super::sigv4::authorization(
                &super::sigv4::SignedRequest {
                    method: "POST",
                    url: &url,
                    headers: &headers,
                    payload_hash: &payload,
                },
                &source.access_key_id,
                &source.secret_access_key,
                &r.region,
                "sts",
                &date,
            );
            let mut req = client.post(url.clone()).body(body.clone());
            for (k, v) in &headers {
                req = req.header(k, v);
            }
            req = req.header("authorization", auth);
            let (retry, err) = match req.send().await {
                Err(e) => (true, e.to_string()),
                Ok(resp) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    if status.as_u16() == 200 {
                        let get = |t: &str| {
                            xml_tag(&text, t).ok_or_else(|| format!("no <{t}> in the response"))
                        };
                        let c = Credentials {
                            access_key_id: get("AccessKeyId")?,
                            secret_access_key: get("SecretAccessKey")?,
                            session_token: Some(get("SessionToken")?),
                        };
                        // As upstream: valid for the requested duration
                        // from now, whatever `Expiration` says.
                        let exp = now + Duration::from_secs(ASSUME_ROLE_SECS);
                        self.memoize(key, &c, exp);
                        return Ok((c, Some(exp)));
                    }
                    (
                        !status.is_client_error(),
                        format!(
                            "AssumeRole of '{}': HTTP {}: {}",
                            r.role_arn,
                            status.as_u16(),
                            xml_tag(&text, "Message").unwrap_or_default()
                        ),
                    )
                }
            };
            // `s_max_retries` (3), client errors never.
            if !retry || attempt > 3 {
                return Err(err);
            }
            tokio::time::sleep(delay).await;
            delay *= 2;
        }
    }

    fn memoized(&self, key: &str) -> Option<Credentials> {
        let m = self.memo.lock();
        m.get(key)
            .filter(|(_, until)| Instant::now() < *until)
            .map(|(c, _)| c.clone())
    }

    fn memoize(&self, key: String, c: &Credentials, exp: SystemTime) {
        let ttl = ttl_until(exp);
        if !ttl.is_zero() {
            self.memo
                .lock()
                .insert(key, (c.clone(), Instant::now() + ttl));
        }
    }

    /// The parsed config and credentials files (`None`: unreadable or
    /// absent).
    fn load_files(&self) -> (Option<ProfileFile>, Option<ProfileFile>) {
        let home = self.var("HOME");
        let path = |var: &str, default: &str| -> Option<PathBuf> {
            match self.var(var) {
                Some(p) => Some(expand_home(&p, home.as_deref())),
                None => home.as_ref().map(|h| PathBuf::from(h).join(default)),
            }
        };
        let read = |p: Option<PathBuf>, config| {
            p.and_then(|p| std::fs::read_to_string(p).ok())
                .map(|t| parse_profile_file(&t, config))
        };
        (
            read(path("AWS_CONFIG_FILE", ".aws/config"), true),
            read(
                path("AWS_SHARED_CREDENTIALS_FILE", ".aws/credentials"),
                false,
            ),
        )
    }
}

/// How long until five minutes before `exp`.
fn ttl_until(exp: SystemTime) -> Duration {
    exp.duration_since(SystemTime::now())
        .ok()
        .and_then(|d| d.checked_sub(EXPIRY_MARGIN))
        .unwrap_or(Duration::ZERO)
}

/// At most `n` bytes of `s` (on a character boundary).
fn truncate(s: &str, n: usize) -> String {
    let mut end = s.len().min(n);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// `aws_construct_sso_token_path`: hex SHA-1 of the session name or start
/// URL.
fn sso_cache_name(key: &str) -> String {
    use sha1::Digest as _;
    super::sigv4::hex(&sha1::Sha1::digest(key.as_bytes()))
}

/// `<service>.<region>.<partition DNS suffix>`
/// (`aws_credentials_provider_construct_endpoint`).
fn regional_host(service: &str, region: &str) -> String {
    let suffix = if region.starts_with("cn-") {
        "amazonaws.com.cn"
    } else if region.starts_with("us-isob-") {
        "sc2s.sgov.gov"
    } else if region.starts_with("us-iso-") {
        "c2s.ic.gov"
    } else if region.starts_with("eu-isoe-") {
        "cloud.adc-e.uk"
    } else if region.starts_with("us-isof-") {
        "csp.hci.ic.gov"
    } else {
        "amazonaws.com"
    };
    format!("{service}.{region}.{suffix}")
}

/// An endpoint override: a URL as given, a bare host over HTTPS.
fn as_url(v: &str) -> String {
    if v.contains("://") {
        v.to_owned()
    } else {
        format!("https://{v}")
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

fn expand_home(p: &str, home: Option<&str>) -> PathBuf {
    match (p.strip_prefix("~/"), home) {
        (Some(rest), Some(h)) => PathBuf::from(h).join(rest),
        _ => PathBuf::from(p),
    }
}

/// A section's properties: lower-case keys; a sub-property is
/// `<key>.<sub>`.
pub type Props = HashMap<String, String>;

/// A parsed AWS shared config or credentials file (`aws_profile_collection`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileFile {
    pub profiles: HashMap<String, Props>,
    pub sso_sessions: HashMap<String, Props>,
    pub services: HashMap<String, Props>,
}

/// Parses an AWS shared config (`config == true`) or credentials file as
/// aws-c-sdkutils' `aws_profile.c`: in a config file, `[default]`,
/// `[profile <name>]` (`[profile default]` supersedes `[default]`),
/// `[sso-session <name>]` and `[services <name>]`, other sections ignored;
/// in a credentials file, `[<name>]` only. Comments start with `#` or `;`
/// (after whitespace on a property line); an indented line continues the
/// previous value, or, under an empty value, is a sub-property.
pub fn parse_profile_file(text: &str, config: bool) -> ProfileFile {
    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Profile,
        Sso,
        Services,
    }
    let mut out = ProfileFile::default();
    // The section being read and whether `[default]` was superseded.
    let mut current: Option<(Kind, String)> = None;
    let mut prefixed_default = false;
    let mut last_key: Option<(String, bool)> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            let (Some((kind, name)), Some((key, empty))) = (&current, &last_key) else {
                continue;
            };
            let props = section(&mut out, *kind, name);
            if *empty {
                if let Some((k, v)) = trimmed.split_once('=') {
                    props.insert(
                        format!("{key}.{}", k.trim().to_ascii_lowercase()),
                        v.trim().to_owned(),
                    );
                }
            } else if let Some(v) = props.get_mut(key) {
                v.push('\n');
                v.push_str(trimmed);
            }
            continue;
        }
        last_key = None;
        if let Some(sec) = trimmed.strip_prefix('[') {
            let sec = sec
                .split(']')
                .next()
                .unwrap_or("")
                .trim()
                .split(['#', ';'])
                .next()
                .unwrap_or("")
                .trim();
            let prefixed = |p: &str| {
                sec.strip_prefix(p)
                    .filter(|r| r.starts_with([' ', '\t']))
                    .map(|r| r.trim().to_owned())
            };
            current = if !config {
                (!sec.is_empty() && prefixed("profile").is_none())
                    .then(|| (Kind::Profile, sec.to_owned()))
            } else if let Some(n) = prefixed("profile") {
                if n == "default" {
                    if !prefixed_default {
                        out.profiles.remove("default");
                    }
                    prefixed_default = true;
                }
                Some((Kind::Profile, n))
            } else if let Some(n) = prefixed("sso-session") {
                Some((Kind::Sso, n))
            } else if let Some(n) = prefixed("services") {
                Some((Kind::Services, n))
            } else if sec == "default" && !prefixed_default {
                Some((Kind::Profile, "default".to_owned()))
            } else {
                None
            };
            if let Some((kind, name)) = &current {
                section(&mut out, *kind, name);
            }
            continue;
        }
        let Some((kind, name)) = &current else {
            continue;
        };
        if let Some((k, v)) = trimmed.split_once('=') {
            // An inline comment needs whitespace before it.
            let v = v.trim();
            let v = match v.find([' ', '\t']) {
                Some(i) if v[i..].trim_start().starts_with(['#', ';']) => &v[..i],
                _ => v,
            };
            let key = k.trim().to_ascii_lowercase();
            let v = v.trim().to_owned();
            last_key = Some((key.clone(), v.is_empty()));
            section(&mut out, *kind, name).insert(key, v);
        }
    }
    fn section<'a>(out: &'a mut ProfileFile, kind: Kind, name: &str) -> &'a mut Props {
        let map = match kind {
            Kind::Profile => &mut out.profiles,
            Kind::Sso => &mut out.sso_sessions,
            Kind::Services => &mut out.services,
        };
        map.entry(name.to_owned()).or_default()
    }
    out
}

/// `aws_profile_collection_new_from_merge`: the credentials file's keys
/// win per profile. `None` without either file.
fn merge(config: Option<&ProfileFile>, credentials: Option<&ProfileFile>) -> Option<ProfileFile> {
    if config.is_none() && credentials.is_none() {
        return None;
    }
    let mut out = config.cloned().unwrap_or_default();
    if let Some(c) = credentials {
        for (name, props) in &c.profiles {
            out.profiles
                .entry(name.clone())
                .or_default()
                .extend(props.clone());
        }
    }
    Some(out)
}

/// The properties of profile `name` in an AWS shared config
/// (`config == true`) or credentials file ([`parse_profile_file`]).
pub fn ini_profile(text: &str, name: &str, config: bool) -> HashMap<String, String> {
    parse_profile_file(text, config)
        .profiles
        .remove(name)
        .unwrap_or_default()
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
fn json_credentials(body: &str) -> Result<Found, String> {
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
        // Role assumption whose STS is unreachable: nothing (anonymous).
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
    fn profile_file_sections() {
        let config = "\
[default]
region = a
[profile default]
region = b
[default]
region = c
[profile p]
services = local
role_arn = arn:x
  continued
[sso-session dev]
sso_region = us-east-1
sso_start_url = https://d.awsapps.com/start
[services local]
sts =
  endpoint_url = http://127.0.0.1:1
s3 =
  endpoint_url = http://127.0.0.1:2
[profilex]
k = v
";
        let f = parse_profile_file(config, true);
        // `[profile default]` supersedes `[default]`, before and after.
        assert_eq!(
            f.profiles["default"].get("region").map(String::as_str),
            Some("b")
        );
        assert_eq!(f.profiles["p"]["role_arn"], "arn:x\ncontinued");
        assert_eq!(f.sso_sessions["dev"]["sso_region"], "us-east-1");
        assert_eq!(
            f.services["local"]["sts.endpoint_url"],
            "http://127.0.0.1:1"
        );
        assert_eq!(f.services["local"]["s3.endpoint_url"], "http://127.0.0.1:2");
        assert!(!f.profiles.contains_key("profilex"));
        // Prefixed sections are not credentials-file profiles.
        let c = parse_profile_file("[profile q]\nk = 1\n[q]\nk = 2\n", false);
        assert_eq!(c.profiles["q"]["k"], "2");
        assert_eq!(c.profiles.len(), 1);
        // Merged per key, the credentials file winning.
        let m = merge(
            Some(&parse_profile_file("[profile q]\nk = c\nonly = c\n", true)),
            Some(&c),
        )
        .unwrap();
        assert_eq!(m.profiles["q"]["k"], "2");
        assert_eq!(m.profiles["q"]["only"], "c");
        assert_eq!(merge(None, None), None);
        assert_eq!(
            sso_cache_name("abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            regional_host("sts", "cn-north-1"),
            "sts.cn-north-1.amazonaws.com.cn"
        );
        assert_eq!(
            regional_host("portal.sso", "eu-west-1"),
            "portal.sso.eu-west-1.amazonaws.com"
        );
    }

    /// Checks the SigV4 `Authorization` of a captured request (signed
    /// headers as it lists them) for `secret`; returns the access key id
    /// and the credential scope.
    fn verify_sigv4(req: &str, secret: &str) -> (String, String) {
        let (head, body) = req.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        let mut rl = lines.next().unwrap().split(' ');
        let (method, path) = (rl.next().unwrap(), rl.next().unwrap());
        let headers: Map<String, String> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let auth = &headers["authorization"];
        let cred = auth
            .split("Credential=")
            .nth(1)
            .unwrap()
            .split(',')
            .next()
            .unwrap();
        let (akid, scope) = cred.split_once('/').unwrap();
        let mut sp = scope.split('/');
        let (_, region, service) = (sp.next().unwrap(), sp.next().unwrap(), sp.next().unwrap());
        let signed = auth
            .split("SignedHeaders=")
            .nth(1)
            .unwrap()
            .split(',')
            .next()
            .unwrap();
        let signed_headers: Vec<(String, String)> = signed
            .split(';')
            .filter(|h| *h != "host")
            .map(|h| (h.to_owned(), headers[h].clone()))
            .collect();
        let url = reqwest::Url::parse(&format!("http://{}{path}", headers["host"])).unwrap();
        let payload = super::super::sigv4::sha256_hex(body.as_bytes());
        let want = super::super::sigv4::authorization(
            &super::super::sigv4::SignedRequest {
                method,
                url: &url,
                headers: &signed_headers,
                payload_hash: &payload,
            },
            akid,
            secret,
            region,
            service,
            &headers["x-amz-date"],
        );
        assert_eq!(auth, &want, "{req}");
        (akid.to_owned(), scope.to_owned())
    }

    fn sts_ok(id: &str, secret: &str, token: &str) -> String {
        format!(
            "<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>{id}</AccessKeyId>\
             <SecretAccessKey>{secret}</SecretAccessKey><SessionToken>{token}</SessionToken>\
             <Expiration>2000-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult>\
             </AssumeRoleResponse>"
        )
    }

    fn with_env(vars: &[(&str, &str)]) -> CredentialProvider {
        let m: Map<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        CredentialProvider::new(Arc::new(move |k| m.get(k).cloned()), Endpoints::default())
    }

    #[tokio::test]
    async fn assume_role_chains() {
        // `outer` is assumed with `inner`'s credentials, `inner` with the
        // static `base` keys.
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_str().unwrap().to_owned();
        std::fs::create_dir(dir.path().join(".aws")).unwrap();
        // Two servers: STS for `inner` and for `outer` (routes match the
        // request line only, so each role gets its own endpoint through a
        // `services` section).
        let (inner_sts, inner_seen) = serve(vec![("POST / ", 200, sts_ok("IK", "IS", "IT"))]).await;
        let (outer_sts, outer_seen) = serve(vec![("POST / ", 200, sts_ok("OK", "OS", "OT"))]).await;
        std::fs::write(
            dir.path().join(".aws/config"),
            format!(
                "[profile outer]\nrole_arn = arn:aws:iam::1:role/outer\nsource_profile = inner\n\
                 role_session_name = sess\nexternal_id = ext id\nregion = eu-west-1\n\
                 endpoint_url = {outer_sts}\n\
                 [profile inner]\nrole_arn = arn:aws:iam::1:role/inner\nsource_profile = base\n\
                 region = us-west-2\nservices = local\n\
                 [services local]\nsts =\n  endpoint_url = {inner_sts}\n\
                 [profile base]\naws_access_key_id = BK\naws_secret_access_key = BS\n\
                 [profile loop1]\nrole_arn = arn:x\nsource_profile = loop2\n\
                 [profile loop2]\nrole_arn = arn:y\nsource_profile = loop1\n\
                 [profile selfref]\nrole_arn = arn:aws:iam::1:role/self\nsource_profile = selfref\n\
                 aws_access_key_id = SK\naws_secret_access_key = SS\nendpoint_url = {inner_sts}\n\
                 region = us-west-2\n"
            ),
        )
        .unwrap();
        let p = with_env(&[("HOME", &home), ("AWS_EC2_METADATA_DISABLED", "true")]);
        assert_eq!(
            p.get(Some("outer"), None).await,
            Some(creds("OK", "OS", Some("OT")))
        );
        // `inner` was assumed with the static keys, in its own region.
        let r = inner_seen.lock()[0].clone();
        let (akid, scope) = verify_sigv4(&r, "BS");
        assert_eq!(akid, "BK");
        assert!(scope.ends_with("/us-west-2/sts/aws4_request"), "{scope}");
        assert!(r.contains(
            "Version=2011-06-15&Action=AssumeRole&RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Finner\
             &RoleSessionName=aws-common-runtime-profile-config-"
        ));
        assert!(r.contains("&DurationSeconds=900"));
        // `outer` with `inner`'s temporary credentials (and token).
        let r = outer_seen.lock()[0].clone();
        let (akid, scope) = verify_sigv4(&r, "IS");
        assert_eq!(akid, "IK");
        assert!(scope.ends_with("/eu-west-1/sts/aws4_request"), "{scope}");
        assert!(r.to_ascii_lowercase().contains("x-amz-security-token: it"));
        assert!(r.ends_with(
            "Version=2011-06-15&Action=AssumeRole&RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fouter\
             &RoleSessionName=sess&ExternalId=ext%20id&DurationSeconds=900"
        ));
        // Cached (900 s, refreshed 5 minutes early).
        assert_eq!(
            p.get(Some("outer"), None).await,
            Some(creds("OK", "OS", Some("OT")))
        );
        assert_eq!((inner_seen.lock().len(), outer_seen.lock().len()), (1, 1));
        // A cycle: no profile provider; nothing else: anonymous.
        assert_eq!(p.get(Some("loop1"), None).await, None);
        // A profile that is its own source, with keys, assumes its role.
        assert_eq!(
            p.get(Some("selfref"), None).await,
            Some(creds("IK", "IS", Some("IT")))
        );
        let (akid, _) = verify_sigv4(&inner_seen.lock()[1], "SS");
        assert_eq!(akid, "SK");
        // `AWS_ENDPOINT_URL_STS` wins over the profile; `AWS_REGION` over
        // its region.
        let (env_sts, env_seen) = serve(vec![("POST / ", 200, sts_ok("EK", "ES", "ET"))]).await;
        let p = with_env(&[
            ("HOME", &home),
            ("AWS_EC2_METADATA_DISABLED", "true"),
            ("AWS_ENDPOINT_URL_STS", &env_sts),
            ("AWS_REGION", "ap-south-1"),
        ]);
        assert_eq!(
            p.get(Some("inner"), None).await,
            Some(creds("EK", "ES", Some("ET")))
        );
        let (_, scope) = verify_sigv4(&env_seen.lock()[0], "BS");
        assert!(scope.ends_with("/ap-south-1/sts/aws4_request"), "{scope}");
        // A refused AssumeRole (client error) is not retried.
        let (bad, bad_seen) = serve(vec![(
            "POST / ",
            403,
            "<ErrorResponse><Error><Message>denied</Message></Error></ErrorResponse>".into(),
        )])
        .await;
        let p = with_env(&[
            ("HOME", &home),
            ("AWS_EC2_METADATA_DISABLED", "true"),
            ("AWS_ENDPOINT_URL", &bad),
            ("AWS_REGION", "us-east-1"),
        ]);
        assert_eq!(p.get(Some("inner"), None).await, None);
        assert_eq!(bad_seen.lock().len(), 1);
    }

    #[tokio::test]
    async fn role_from_credential_source_web_identity_and_process() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_str().unwrap().to_owned();
        std::fs::create_dir(dir.path().join(".aws")).unwrap();
        let (ecs, _) = serve(vec![("GET /creds", 200, JSON.into())]).await;
        let (sts, sts_seen) = serve(vec![("POST / ", 200, sts_ok("RK", "RS", "RT"))]).await;
        let wi = "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult>\
                  <Credentials><AccessKeyId>WK</AccessKeyId><SecretAccessKey>WS</SecretAccessKey>\
                  <SessionToken>WT</SessionToken></Credentials></AssumeRoleWithWebIdentityResult>\
                  </AssumeRoleWithWebIdentityResponse>";
        let (wsts, wseen) = serve(vec![("POST / ", 200, wi.into())]).await;
        let tok = dir.path().join("tok");
        std::fs::write(&tok, "JWT\n").unwrap();
        let script = dir.path().join("creds.sh");
        std::fs::write(
            &script,
            "echo warning >&2\nprintf '%s' '{\"Version\": 1, \"AccessKeyId\": \"PK\", \
             \"SecretAccessKey\": \"PS\", \"SessionToken\": \"PT\"}'\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join(".aws/config"),
            format!(
                "[profile ecsrole]\nrole_arn = arn:aws:iam::1:role/e\n\
                 credential_source = ecscontainer\nregion = us-east-2\nendpoint_url = {sts}\n\
                 [profile bad]\nrole_arn = arn:x\ncredential_source = Nowhere\n\
                 [profile wi]\nrole_arn = arn:aws:iam::1:role/w\nweb_identity_token_file = {}\n\
                 role_session_name = ws\nregion = us-east-2\nendpoint_url = {wsts}\n\
                 [profile proc]\ncredential_process = sh {}\n\
                 [profile proc-with-keys]\ncredential_process = false\n\
                 aws_access_key_id = K\naws_secret_access_key = S\n\
                 [profile proc-fails]\ncredential_process = exit 1\n",
                tok.display(),
                script.display()
            ),
        )
        .unwrap();
        let full = format!("{ecs}/creds");
        let p = with_env(&[
            ("HOME", &home),
            ("AWS_EC2_METADATA_DISABLED", "true"),
            ("AWS_CONTAINER_CREDENTIALS_FULL_URI", &full),
        ]);
        // The ECS credentials sign the AssumeRole; the role's are used.
        assert_eq!(
            p.get(Some("ecsrole"), None).await,
            Some(creds("RK", "RS", Some("RT")))
        );
        let (akid, scope) = verify_sigv4(&sts_seen.lock()[0], "IS");
        assert_eq!(akid, "IK");
        assert!(scope.ends_with("/us-east-2/sts/aws4_request"), "{scope}");
        // An unknown credential_source: no profile provider; ECS (chain
        // step 5) then answers.
        assert_eq!(
            p.get(Some("bad"), None).await,
            Some(creds("IK", "IS", Some("IT")))
        );
        let p = with_env(&[("HOME", &home), ("AWS_EC2_METADATA_DISABLED", "true")]);
        assert_eq!(
            p.get(Some("wi"), None).await,
            Some(creds("WK", "WS", Some("WT")))
        );
        assert!(wseen.lock()[0].ends_with(
            "Action=AssumeRoleWithWebIdentity&Version=2011-06-15\
             &RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fw&RoleSessionName=ws&WebIdentityToken=JWT"
        ));
        assert_eq!(
            p.get(Some("proc"), None).await,
            Some(creds("PK", "PS", Some("PT")))
        );
        // Static keys win over `credential_process`.
        assert_eq!(
            p.get(Some("proc-with-keys"), None).await,
            Some(creds("K", "S", None))
        );
        assert_eq!(p.get(Some("proc-fails"), None).await, None);
    }

    #[tokio::test]
    async fn sso_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_str().unwrap().to_owned();
        std::fs::create_dir_all(dir.path().join(".aws/sso/cache")).unwrap();
        let role = r#"{"roleCredentials":{"accessKeyId":"SK","secretAccessKey":"SS","sessionToken":"ST","expiration":32503680000000}}"#;
        let (portal, seen) = serve(vec![(
            "GET /federation/credentials?account_id=123456789012&role_name=Dev%20Role ",
            200,
            role.into(),
        )])
        .await;
        std::fs::write(
            dir.path().join(".aws/config"),
            "[profile new]\nsso_session = abc\nsso_account_id = 123456789012\n\
             sso_role_name = Dev Role\naws_access_key_id = IGNORED\naws_secret_access_key = X\n\
             [sso-session abc]\nsso_region = eu-west-1\nsso_start_url = https://d.awsapps.com/start\n\
             [profile legacy]\nsso_start_url = abc\nsso_region = us-east-1\n\
             sso_account_id = 123456789012\nsso_role_name = Dev Role\n\
             [profile mismatch]\nsso_session = abc\nsso_region = us-east-2\n\
             sso_account_id = 123456789012\nsso_role_name = Dev Role\n\
             aws_access_key_id = FALLBACK\naws_secret_access_key = F\n",
        )
        .unwrap();
        // `aws sso login`'s cache: SHA-1 of the session name (`abc`), and
        // of the start URL for legacy profiles (here also `abc`).
        let token = dir
            .path()
            .join(".aws/sso/cache/a9993e364706816aba3e25717850c26c9cd0d89d.json");
        std::fs::write(
            &token,
            r#"{"accessToken":"BEARER","expiresAt":"2999-01-01T00:00:00Z","region":"eu-west-1"}"#,
        )
        .unwrap();
        let p = with_env(&[
            ("HOME", &home),
            ("AWS_EC2_METADATA_DISABLED", "true"),
            ("AWS_ENDPOINT_URL_SSO", &portal),
        ]);
        // SSO comes before the profile's static keys.
        assert_eq!(
            p.get(Some("new"), None).await,
            Some(creds("SK", "SS", Some("ST")))
        );
        let req = seen.lock()[0].to_ascii_lowercase();
        assert!(req.contains("x-amz-sso_bearer_token: bearer"), "{req}");
        assert!(req.contains("user-agent: aws-sdk-crt/sso-credentials-provider"));
        // Cached until shortly before `expiration`.
        assert_eq!(
            p.get(Some("new"), None).await,
            Some(creds("SK", "SS", Some("ST")))
        );
        assert_eq!(seen.lock().len(), 1);
        let p2 = with_env(&[
            ("HOME", &home),
            ("AWS_EC2_METADATA_DISABLED", "true"),
            ("AWS_ENDPOINT_URL", &portal),
        ]);
        assert_eq!(
            p2.get(Some("legacy"), None).await,
            Some(creds("SK", "SS", Some("ST")))
        );
        // The profile and its session disagree: no SSO provider, the
        // static keys.
        assert_eq!(
            p2.get(Some("mismatch"), None).await,
            Some(creds("FALLBACK", "F", None))
        );
        // An expired token fails SSO (no refresh, as upstream); the next
        // provider answers.
        std::fs::write(
            &token,
            r#"{"accessToken":"BEARER","expiresAt":"2000-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        let p3 = with_env(&[
            ("HOME", &home),
            ("AWS_EC2_METADATA_DISABLED", "true"),
            ("AWS_ENDPOINT_URL_SSO", &portal),
        ]);
        assert_eq!(
            p3.get(Some("new"), None).await,
            Some(creds("IGNORED", "X", None))
        );
        assert_eq!(seen.lock().len(), 2);
        // The regional portal name without an override.
        let sso = p3
            .sso_params(
                &parse_profile_file(
                    &std::fs::read_to_string(dir.path().join(".aws/config")).unwrap(),
                    true,
                ),
                "new",
            )
            .unwrap();
        assert_eq!(sso.endpoint, portal);
        let p4 = with_env(&[("HOME", &home)]);
        let sso = p4
            .sso_params(
                &parse_profile_file(
                    &std::fs::read_to_string(dir.path().join(".aws/config")).unwrap(),
                    true,
                ),
                "new",
            )
            .unwrap();
        assert_eq!(sso.endpoint, "https://portal.sso.eu-west-1.amazonaws.com");
        assert_eq!(sso.token_file, token);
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
