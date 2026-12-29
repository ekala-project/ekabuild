//! Substitution settings, with upstream defaults.

use std::path::PathBuf;
use std::time::Duration;

use ekabuild_config::DaemonSettings;
use ekabuild_core::StoreDir;

use crate::transfer::{ProxyEnv, TransferSettings, ssl_cert_file};

/// Everything the [`Substituter`](crate::Substituter) needs.
#[derive(Debug, Clone)]
pub struct SubstConfig {
    /// The local store directory; caches for another one are refused.
    pub store_dir: StoreDir,
    /// `substituters`, in configuration order (re-ordered by priority).
    pub substituters: Vec<String>,
    /// `trusted-public-keys`.
    pub trusted_public_keys: Vec<String>,
    /// `secret-key-files` (their public halves are trusted too).
    pub secret_key_files: Vec<PathBuf>,
    /// `require-sigs`.
    pub require_sigs: bool,
    /// `fallback`: when a substituter errors and nothing else has the
    /// path, log instead of failing.
    pub fallback: bool,
    /// `max-substitution-jobs`, daemon-wide (Decision 22); values below 1
    /// act as 1.
    pub max_substitution_jobs: usize,
    /// `narinfo-cache-negative-ttl`.
    pub narinfo_cache_negative_ttl: Duration,
    /// `narinfo-cache-positive-ttl`.
    pub narinfo_cache_positive_ttl: Duration,
    /// `narinfo-cache-meta-ttl` (how long `nix-cache-info` is reused).
    pub narinfo_cache_meta_ttl: Duration,
    /// Upper bound on in-memory narinfo cache entries.
    pub narinfo_cache_max_entries: usize,
    /// How long a cache stays disabled after a transfer error (upstream:
    /// 60 s, `HttpBinaryCacheStore::disable`).
    pub disable_after_error: Duration,
    /// File transfer settings.
    pub transfer: TransferSettings,
}

impl Default for SubstConfig {
    fn default() -> Self {
        Self {
            store_dir: StoreDir::default(),
            substituters: vec!["https://cache.nixos.org/".into()],
            trusted_public_keys: vec![
                "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=".into(),
            ],
            secret_key_files: Vec::new(),
            require_sigs: true,
            fallback: false,
            max_substitution_jobs: 16,
            narinfo_cache_negative_ttl: Duration::from_secs(3600),
            narinfo_cache_positive_ttl: Duration::from_secs(30 * 24 * 3600),
            narinfo_cache_meta_ttl: Duration::from_secs(7 * 24 * 3600),
            narinfo_cache_max_entries: 1 << 20,
            disable_after_error: Duration::from_secs(60),
            transfer: TransferSettings::default(),
        }
    }
}

fn parse_other<T: std::str::FromStr>(s: &DaemonSettings, name: &str) -> Option<T> {
    s.other.get(name).and_then(|v| v.trim().parse().ok())
}

impl SubstConfig {
    /// Settings from a loaded `nix.conf`.
    pub fn from_settings(s: &DaemonSettings, store_dir: StoreDir) -> Self {
        let d = TransferSettings::default();
        let ms = |name: &str, default: Duration| {
            parse_other::<u64>(s, name).map_or(default, Duration::from_millis)
        };
        let transfer = TransferSettings {
            connect_timeout: Duration::from_secs(s.connect_timeout),
            stalled_download_timeout: parse_other::<u64>(s, "stalled-download-timeout")
                .map_or(d.stalled_download_timeout, Duration::from_secs),
            attempts: parse_other(s, "filetransfer-retry-attempts").unwrap_or(d.attempts),
            retry_delay: ms("filetransfer-retry-delay", d.retry_delay),
            retry_delay_rate_limited: ms(
                "filetransfer-retry-delay-rate-limited",
                d.retry_delay_rate_limited,
            ),
            retry_max_delay: ms("filetransfer-retry-max-delay", d.retry_max_delay),
            retry_jitter: parse_other(s, "filetransfer-retry-jitter").unwrap_or(d.retry_jitter),
            http_connections: parse_other(s, "http-connections").unwrap_or(d.http_connections),
            netrc_file: Some(netrc_file(s, |k| std::env::var(k).ok())),
            ca_file: ssl_cert_file(s.other.get("ssl-cert-file").map(String::as_str), |k| {
                std::env::var(k).ok()
            }),
            proxies: ProxyEnv::from_env(),
            user_agent: user_agent(&d.user_agent, s),
            download_speed: parse_other(s, "download-speed").unwrap_or(0),
            http2: parse_other(s, "http2").unwrap_or(d.http2),
            ..d
        };
        Self {
            store_dir,
            substituters: s.substituters.clone(),
            trusted_public_keys: s.trusted_public_keys.clone(),
            secret_key_files: s.secret_key_files.iter().map(PathBuf::from).collect(),
            require_sigs: s.require_sigs,
            fallback: s.fallback,
            max_substitution_jobs: s.max_substitution_jobs.max(1) as usize,
            narinfo_cache_negative_ttl: Duration::from_secs(s.narinfo_cache_negative_ttl.into()),
            narinfo_cache_positive_ttl: Duration::from_secs(s.narinfo_cache_positive_ttl.into()),
            narinfo_cache_meta_ttl: Duration::from_secs(s.narinfo_cache_meta_ttl.into()),
            transfer,
            ..Self::default()
        }
    }
}

/// `base` with `user-agent-suffix` appended after a space, if set
/// (`nix:src/libstore/filetransfer.cc` `CURLOPT_USERAGENT`).
pub fn user_agent(base: &str, s: &DaemonSettings) -> String {
    match s.other.get("user-agent-suffix").map(|v| v.trim()) {
        Some(v) if !v.is_empty() => format!("{base} {v}"),
        _ => base.to_owned(),
    }
}

/// `netrc-file`: the setting, else `$NIX_CONF_DIR/netrc` (`nixConfDir()`,
/// `nix:src/libstore/include/nix/store/filetransfer.hh`).
pub fn netrc_file(s: &DaemonSettings, env: impl Fn(&str) -> Option<String>) -> PathBuf {
    match s.other.get("netrc-file").map(|v| v.trim()) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from(
            env("NIX_CONF_DIR")
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| ekabuild_config::paths::DEFAULT_CONF_DIR.to_owned()),
        )
        .join("netrc"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_settings() {
        let mut s = DaemonSettings {
            max_substitution_jobs: 0,
            ..Default::default()
        };
        s.other
            .insert("stalled-download-timeout".into(), "7".into());
        s.other.insert("http-connections".into(), "3".into());
        s.other
            .insert("filetransfer-retry-attempts".into(), "2".into());
        let c = SubstConfig::from_settings(&s, StoreDir::default());
        assert_eq!(c.max_substitution_jobs, 1);
        assert_eq!(c.transfer.stalled_download_timeout, Duration::from_secs(7));
        assert_eq!(c.transfer.http_connections, 3);
        assert_eq!(c.transfer.attempts, 2);
        assert_eq!(c.transfer.connect_timeout, Duration::from_secs(15));
        assert_eq!(c.substituters, vec!["https://cache.nixos.org/".to_owned()]);
        assert_eq!(c.transfer.download_speed, 0);
        assert!(!c.transfer.user_agent.contains(' '));

        s.other.insert("download-speed".into(), "64".into());
        s.other.insert("user-agent-suffix".into(), "corp/1".into());
        let c = SubstConfig::from_settings(&s, StoreDir::default());
        assert_eq!(c.transfer.download_speed, 64);
        assert!(
            c.transfer.user_agent.ends_with(" corp/1"),
            "{}",
            c.transfer.user_agent
        );
    }

    /// Concern 252: a session's transfer overrides get their own client
    /// (`SubstShared::transfer_for`); the daemon's own settings share one.
    #[test]
    fn session_transfer_overrides() {
        let s = DaemonSettings::default();
        let c = SubstConfig::from_settings(&s, StoreDir::default());
        assert!(c.transfer.http2);
        let shared = crate::SubstShared::new(&c).unwrap();
        let same = shared.transfer_for(&c.transfer);
        assert!(std::sync::Arc::ptr_eq(
            &same,
            &shared.transfer_for(&c.transfer)
        ));

        let mut client = s.clone();
        client.connect_timeout = 3;
        client.other.insert("http2".into(), "false".into());
        let c2 = SubstConfig::from_settings(&client, StoreDir::default());
        assert!(!c2.transfer.http2);
        assert_ne!(c.transfer.fingerprint(), c2.transfer.fingerprint());
        let own = shared.transfer_for(&c2.transfer);
        assert!(!std::sync::Arc::ptr_eq(&same, &own));
        assert_eq!(own.settings().connect_timeout, Duration::from_secs(3));
        assert!(!own.settings().http2);
    }

    #[test]
    fn netrc_and_ssl_cert_file() {
        let mut s = DaemonSettings::default();
        let none = |_: &str| None;
        assert_eq!(netrc_file(&s, none), PathBuf::from("/etc/nix/netrc"));
        let conf = |k: &str| (k == "NIX_CONF_DIR").then(|| "/t/etc".to_owned());
        assert_eq!(netrc_file(&s, conf), PathBuf::from("/t/etc/netrc"));
        s.other.insert("netrc-file".into(), "/run/n".into());
        assert_eq!(netrc_file(&s, conf), PathBuf::from("/run/n"));

        // The setting wins over the environment; `NIX_SSL_CERT_FILE` over
        // `SSL_CERT_FILE`; empty variables are ignored; an empty setting
        // means none.
        let env = |k: &str| match k {
            "NIX_SSL_CERT_FILE" => Some(String::new()),
            "SSL_CERT_FILE" => Some("/b".to_owned()),
            _ => None,
        };
        assert_eq!(ssl_cert_file(Some("/a"), env), Some(PathBuf::from("/a")));
        assert_eq!(ssl_cert_file(Some(" "), env), None);
        assert_eq!(ssl_cert_file(None, env), Some(PathBuf::from("/b")));
        let both = |k: &str| match k {
            "NIX_SSL_CERT_FILE" => Some("/n".to_owned()),
            "SSL_CERT_FILE" => Some("/b".to_owned()),
            _ => None,
        };
        assert_eq!(ssl_cert_file(None, both), Some(PathBuf::from("/n")));
    }
}
