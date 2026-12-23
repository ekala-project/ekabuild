//! Substitution settings, with upstream defaults.

use std::path::PathBuf;
use std::time::Duration;

use ekabuild_config::DaemonSettings;
use ekabuild_core::StoreDir;

use crate::transfer::TransferSettings;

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
    }
}
