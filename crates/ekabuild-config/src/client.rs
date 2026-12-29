//! Per-session settings from a client's `SetOptions`
//! (`nix:src/libstore/daemon.cc`, `struct ClientSettings` at lines 222–312
//! and the `SetOptions` op at lines 836–869), with Decision 22 applied.

use std::collections::BTreeMap;

use crate::settings::{DaemonSettings, Scope, SettingInfo, resolve};

/// The decoded body of `SetOptions` (`daemon.cc` lines 838–858).
///
/// Field types follow the wire (`readInt`, 64-bit). The obsolete
/// `useBuildHook`, `logType` and `printBuildTrace` words are not included.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientOptions {
    /// `keepFailed`.
    pub keep_failed: bool,
    /// `keepGoing`.
    pub keep_going: bool,
    /// `tryFallback`.
    pub try_fallback: bool,
    /// `verbosity` (`Verbosity` level).
    pub verbosity: u64,
    /// `maxBuildJobs`.
    pub max_build_jobs: u64,
    /// `maxSilentTime`.
    pub max_silent_time: u64,
    /// `verboseBuild`: upstream reads `readInt(conn.from) == 0` (the client
    /// sends `lvlError` (0) for verbose builds).
    pub verbose_build: bool,
    /// `buildCores`.
    pub build_cores: u64,
    /// `useSubstitutes`.
    pub use_substitutes: bool,
    /// The `overrides` map, in wire order. Upstream stores it in a
    /// `std::map` with `emplace`, so for a duplicated name the **first**
    /// value wins and names are processed in sorted order.
    pub overrides: Vec<(String, String)>,
}

/// Why a client override was not applied as sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IgnoreReason {
    /// Untrusted client, restricted setting.
    Restricted,
    /// Untrusted client, substituter not in `substituters` or
    /// `trusted-substituters`; the others in the list were applied.
    UntrustedSubstituter(String),
    /// `plugin-files` is never forwarded.
    PluginFiles,
    /// `experimental-features` is never forwarded (upstream logs at debug
    /// level only).
    ExperimentalFeatures,
    /// `ssh-auth-sock` is obsolete and silently ignored.
    Obsolete,
    /// Not a libstore or file-transfer setting; upstream's `settings.set`
    /// returns `false` and nothing is reported.
    NotStoreSetting,
    /// The value did not parse; upstream logs the `UsageError` as a warning.
    InvalidValue(String),
    /// Decision 22: the value was above the daemon's and was lowered to it.
    Clamped {
        /// What the session got instead.
        effective: u64,
    },
}

/// A client override that was ignored or adjusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredOverride {
    /// Setting name as sent.
    pub name: String,
    /// Value as sent.
    pub value: String,
    /// Why.
    pub reason: IgnoreReason,
}

impl IgnoredOverride {
    /// Whether upstream would send a warning to the client for this.
    pub fn warn_client(&self) -> bool {
        matches!(
            self.reason,
            IgnoreReason::Restricted
                | IgnoreReason::UntrustedSubstituter(_)
                | IgnoreReason::PluginFiles
                | IgnoreReason::InvalidValue(_)
        )
    }

    /// The warning text, upstream-exact where upstream warns.
    pub fn message(&self) -> String {
        match &self.reason {
            IgnoreReason::Restricted => format!(
                "ignoring the client-specified setting '{}', because it is a restricted setting and you are not a trusted user",
                self.name
            ),
            IgnoreReason::UntrustedSubstituter(s) => format!(
                "ignoring untrusted substituter '{s}', you are not a trusted user.\nRun `man nix.conf` for more information on the `substituters` configuration option."
            ),
            IgnoreReason::PluginFiles => "Ignoring the client-specified plugin-files.\nThe client specifying plugins to the daemon never made sense, and was removed in Nix >=2.14.".to_owned(),
            IgnoreReason::ExperimentalFeatures => "Ignoring the client-specified experimental features".to_owned(),
            IgnoreReason::Obsolete => format!("ignoring obsolete client setting '{}'", self.name),
            IgnoreReason::NotStoreSetting => format!("ignoring client setting '{}': not a store setting", self.name),
            IgnoreReason::InvalidValue(e) => e.clone(),
            IgnoreReason::Clamped { effective } => format!(
                "client-specified '{}' = {} lowered to the daemon's {} (daemon-wide limit)",
                self.name, self.value, effective
            ),
        }
    }
}

/// The effective settings for one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSettings {
    /// Daemon settings merged with the client's.
    pub settings: DaemonSettings,
    /// The client's verbosity.
    pub verbosity: u64,
    /// The client's `verboseBuild`.
    pub verbose_build: bool,
    /// Overrides that were ignored or adjusted, in processing order.
    pub ignored: Vec<IgnoredOverride>,
}

impl SessionSettings {
    /// Decision 22: client `max-jobs = 0` means "no local builds for this
    /// request" (remote builders only).
    pub fn local_builds_disabled(&self) -> bool {
        self.settings.max_jobs == 0
    }
}

/// Settings an untrusted client may still set (`daemon.cc` lines 297–301):
/// `timeout`, `max-silent-time`, `build-poll-interval`, `connect-timeout`,
/// and `builders` only when empty. Canonical names only: an untrusted
/// `build-timeout` alias is restricted.
fn untrusted_allowed(name: &str, value: &str) -> bool {
    matches!(
        name,
        "timeout" | "max-silent-time" | "build-poll-interval" | "connect-timeout"
    ) || (name == "builders" && value.is_empty())
}

/// Merge a client's `SetOptions` into the daemon settings for one session,
/// following `ClientSettings::apply` and then Decision 22.
///
/// Upstream order: the fixed fields are applied for every client, trusted
/// or not (lines 237–245); then each override in name order (lines
/// 247–312): `ssh-auth-sock` is ignored; `experimental-features` is
/// ignored; `plugin-files` is ignored with a warning; a trusted client, or
/// an [`untrusted_allowed`] setting, goes to `settings.set` (only libstore
/// and file-transfer settings, so e.g. `trusted-users` is silently
/// ignored even for trusted clients; an invalid value is a warning); an
/// untrusted `substituters` (or alias `binary-caches`) is filtered to the
/// daemon's `substituters` ∪ `trusted-substituters` and **replaces** the
/// list; anything else is restricted.
///
/// Decision 22 then clamps `max-jobs`, `cores` and `max-substitution-jobs`
/// to the daemon's values: a client may only lower them. `cores = 0` means
/// "all cores", so a non-zero value on one side wins over 0 on the other.
pub fn apply_client_options(
    daemon: &DaemonSettings,
    opts: &ClientOptions,
    trusted: bool,
) -> SessionSettings {
    let mut s = daemon.clone();
    let mut ignored = Vec::new();
    let sat32 = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);

    s.keep_failed = opts.keep_failed;
    s.keep_going = opts.keep_going;
    s.fallback = opts.try_fallback;
    // Decision 40 (c) (replaces Decision 28; corrected 2026-12-28): a
    // client's `max-jobs` is its request's share of the daemon-wide pool,
    // at most N local builds at once and N as its weight when slots are
    // contended (`ekabuild-sched` pool docs); it is clamped to the
    // daemon's below, so it can never raise the global limit. As upstream,
    // the fixed field applies for every client, trusted or not
    // (`nix:src/libstore/daemon.cc:241`); only the overrides map is
    // restricted. C++ clients always send it (their own `max-jobs`,
    // default 1; `remote-store.cc:150` erases it from the overrides map),
    // so every client gets exactly the per-request limit upstream's
    // `Worker` would apply; 0 means no local builds (Decision 22).
    s.max_jobs = sat32(opts.max_build_jobs);
    // `time_t` on the daemon side.
    s.max_silent_time = i64::try_from(opts.max_silent_time).unwrap_or(i64::MAX);
    s.cores = sat32(opts.build_cores);
    s.substitute = opts.use_substitutes;

    let mut overrides: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in &opts.overrides {
        overrides.entry(k.as_str()).or_insert(v.as_str());
    }

    for (&name, &value) in &overrides {
        let mut ignore = |reason| {
            ignored.push(IgnoredOverride {
                name: name.to_owned(),
                value: value.to_owned(),
                reason,
            })
        };
        if name == "ssh-auth-sock" {
            ignore(IgnoreReason::Obsolete);
        } else if name == "experimental-features" {
            ignore(IgnoreReason::ExperimentalFeatures);
        } else if name == "plugin-files" {
            ignore(IgnoreReason::PluginFiles);
        } else if trusted || untrusted_allowed(name, value) {
            match resolve(name) {
                // Decision 40 (c): a client's `max-jobs = auto` is the
                // daemon's `max-jobs`, not the daemon host's CPU count.
                Some((info, _)) if info.name == "max-jobs" && value.trim() == "auto" => {
                    s.max_jobs = daemon.max_jobs;
                }
                Some((info, append)) if info.scope == Scope::Store => {
                    if let Err(e) = s.set_resolved(info, value, append) {
                        ignore(IgnoreReason::InvalidValue(e.to_string()));
                    }
                }
                _ => ignore(IgnoreReason::NotStoreSetting),
            }
        } else if is_substituters(name) {
            let mut allowed: Vec<StoreRef> = s
                .trusted_substituters
                .iter()
                .map(|x| StoreRef::parse(x))
                .collect();
            allowed.extend(s.substituters.iter().map(|x| StoreRef::parse(x)));
            let mut accepted = Vec::new();
            for sub in value
                .split([' ', '\t', '\n', '\r'])
                .filter(|t| !t.is_empty())
            {
                if StoreRef::parse(sub).trusted_by(&allowed) {
                    accepted.push(sub.to_owned());
                } else {
                    ignore(IgnoreReason::UntrustedSubstituter(sub.to_owned()));
                }
            }
            s.substituters = accepted;
        } else {
            ignore(IgnoreReason::Restricted);
        }
    }

    // Decision 22: daemon-wide limits, a client may only lower them.
    let mut clamp = |name: &str, field: &mut u32, daemon_v: u32, zero_is_unlimited: bool| {
        let requested = *field;
        let effective = if zero_is_unlimited {
            match (requested, daemon_v) {
                (0, d) => d,
                (r, 0) => r,
                (r, d) => r.min(d),
            }
        } else {
            requested.min(daemon_v)
        };
        // A client `cores = 0` ("all", the default every client sends)
        // simply defers to the daemon: not worth reporting.
        if effective != requested && !(zero_is_unlimited && requested == 0) {
            ignored.push(IgnoredOverride {
                name: name.to_owned(),
                value: requested.to_string(),
                reason: IgnoreReason::Clamped {
                    effective: u64::from(effective),
                },
            });
        }
        *field = effective;
    };
    clamp("max-jobs", &mut s.max_jobs, daemon.max_jobs, false);
    clamp("cores", &mut s.cores, daemon.cores, true);
    clamp(
        "max-substitution-jobs",
        &mut s.max_substitution_jobs,
        daemon.max_substitution_jobs,
        false,
    );

    SessionSettings {
        settings: s,
        verbosity: opts.verbosity,
        verbose_build: opts.verbose_build,
        ignored,
    }
}

fn is_substituters(name: &str) -> bool {
    let info: Option<&SettingInfo> = crate::settings::lookup(name);
    info.is_some_and(|i| i.name == "substituters")
}

/// Just enough of upstream `StoreReference` to compare substituters the way
/// `daemon.cc` does (lines 251–282): `scheme://authority` plus query
/// parameters as an unordered map, compared structurally; other forms
/// (`auto`, `daemon`, paths) compare as their text. Percent-encoding is not
/// normalised.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StoreRef {
    scheme: Option<String>,
    authority: String,
    params: BTreeMap<String, String>,
}

impl StoreRef {
    fn parse(s: &str) -> Self {
        let (base, query) = s.split_once('?').unwrap_or((s, ""));
        let mut params = BTreeMap::new();
        for kv in query.split('&').filter(|kv| !kv.is_empty()) {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            params.entry(k.to_owned()).or_insert_with(|| v.to_owned());
        }
        let (scheme, authority) = match base.split_once("://") {
            Some((sch, auth)) => (Some(sch.to_owned()), auth.to_owned()),
            None => (None, base.to_owned()),
        };
        Self {
            scheme,
            authority,
            params,
        }
    }

    /// Upstream `tryTrust`: exact match, or a `scheme://` reference whose
    /// authority lacks a trailing `/` matches once one is appended.
    fn trusted_by(mut self, allowed: &[StoreRef]) -> bool {
        if allowed.contains(&self) {
            return true;
        }
        if self.scheme.is_some() && !self.authority.ends_with('/') {
            self.authority.push('/');
            return allowed.contains(&self);
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn daemon() -> DaemonSettings {
        DaemonSettings {
            max_jobs: 8,
            cores: 4,
            max_substitution_jobs: 16,
            trusted_substituters: vec![
                "https://trusted.example/".into(),
                "s3://bucket?region=eu&profile=x".into(),
            ],
            ..DaemonSettings::default()
        }
    }

    fn opts(overrides: &[(&str, &str)]) -> ClientOptions {
        ClientOptions {
            max_build_jobs: 1,
            use_substitutes: true,
            overrides: overrides
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
            ..ClientOptions::default()
        }
    }

    fn reasons(s: &SessionSettings) -> Vec<(&str, &IgnoreReason)> {
        s.ignored
            .iter()
            .map(|i| (i.name.as_str(), &i.reason))
            .collect()
    }

    #[test]
    fn fixed_fields_apply_to_untrusted() {
        let o = ClientOptions {
            keep_failed: true,
            keep_going: true,
            try_fallback: true,
            verbosity: 5,
            max_build_jobs: 3,
            max_silent_time: 60,
            verbose_build: true,
            build_cores: 2,
            use_substitutes: false,
            overrides: vec![],
        };
        let s = apply_client_options(&daemon(), &o, false);
        assert!(s.settings.keep_failed && s.settings.keep_going && s.settings.fallback);
        assert!(!s.settings.substitute);
        assert_eq!(
            s.settings.max_jobs, 3,
            "an untrusted client's max-jobs is its share, as upstream (Decision 40 (c))"
        );
        assert_eq!(s.settings.cores, 2);
        assert_eq!(s.settings.max_silent_time, 60);
        assert_eq!((s.verbosity, s.verbose_build), (5, true));
        assert!(s.ignored.is_empty());
    }

    #[test]
    fn untrusted_rules() {
        let s = apply_client_options(
            &daemon(),
            &opts(&[
                ("timeout", "10"),
                ("max-silent-time", "20"),
                ("build-poll-interval", "1"),
                ("connect-timeout", "3"),
                ("builders", ""),
                ("build-timeout", "5"),
                ("sandbox", "false"),
                ("require-sigs", "false"),
                ("trusted-users", "eve"),
                ("post-build-hook", "/bin/evil"),
            ]),
            false,
        );
        let st = &s.settings;
        assert_eq!(
            (st.timeout, st.max_silent_time, st.build_poll_interval),
            (10, 20, 1)
        );
        assert_eq!(st.connect_timeout, 3);
        assert_eq!(st.builders, "");
        assert!(st.require_sigs);
        assert_eq!(st.trusted_users, ["root"]);
        assert_eq!(
            reasons(&s),
            [
                ("build-timeout", &IgnoreReason::Restricted),
                ("post-build-hook", &IgnoreReason::Restricted),
                ("require-sigs", &IgnoreReason::Restricted),
                ("sandbox", &IgnoreReason::Restricted),
                ("trusted-users", &IgnoreReason::Restricted),
            ]
        );
        assert!(s.ignored.iter().all(IgnoredOverride::warn_client));
        assert_eq!(
            s.ignored[0].message(),
            "ignoring the client-specified setting 'build-timeout', because it is a restricted setting and you are not a trusted user"
        );
        // Non-empty builders is restricted.
        let s = apply_client_options(&daemon(), &opts(&[("builders", "ssh://x")]), false);
        assert_eq!(reasons(&s), [("builders", &IgnoreReason::Restricted)]);
    }

    #[test]
    fn cas_overrides() {
        let o = opts(&[
            ("cas-cold-tier", "false"),
            ("cas-fetch-connections", "1"),
            ("cas-min-free", "0"),
            ("cas-prefer-chunked", "false"),
            ("cas-substitution", "false"),
        ]);
        // Trusted: the two store settings apply, the daemon-wide ones not.
        let s = apply_client_options(&daemon(), &o, true);
        let st = &s.settings;
        assert!(!st.cas_cold_tier && !st.cas_substitution);
        assert!(st.cas_prefer_chunked);
        assert_eq!((st.cas_fetch_connections, st.cas_min_free), (32, 1 << 30));
        assert_eq!(
            reasons(&s),
            [
                ("cas-fetch-connections", &IgnoreReason::NotStoreSetting),
                ("cas-min-free", &IgnoreReason::NotStoreSetting),
                ("cas-prefer-chunked", &IgnoreReason::NotStoreSetting),
            ]
        );
        // Untrusted: all restricted.
        let s = apply_client_options(&daemon(), &o, false);
        assert!(s.settings.cas_cold_tier && s.settings.cas_substitution);
        assert!(
            s.ignored
                .iter()
                .all(|i| i.reason == IgnoreReason::Restricted)
        );
        assert_eq!(s.ignored.len(), 5);
    }

    #[test]
    fn untrusted_substituters() {
        let s = apply_client_options(
            &daemon(),
            &opts(&[(
                "substituters",
                "https://cache.nixos.org https://trusted.example https://evil.example s3://bucket?profile=x&region=eu",
            )]),
            false,
        );
        // Trailing-slash retry and unordered params both match.
        assert_eq!(
            s.settings.substituters,
            [
                "https://cache.nixos.org",
                "https://trusted.example",
                "s3://bucket?profile=x&region=eu"
            ]
        );
        assert_eq!(
            reasons(&s),
            [(
                "substituters",
                &IgnoreReason::UntrustedSubstituter("https://evil.example".into())
            )]
        );
        assert!(s.ignored[0].message().starts_with(
            "ignoring untrusted substituter 'https://evil.example', you are not a trusted user.\n"
        ));
        // The alias works the same; an empty list empties the substituters.
        let s = apply_client_options(&daemon(), &opts(&[("binary-caches", "")]), false);
        assert!(s.settings.substituters.is_empty());
        // `extra-substituters` is not the setting's name: restricted.
        let s = apply_client_options(
            &daemon(),
            &opts(&[("extra-substituters", "https://trusted.example/")]),
            false,
        );
        assert_eq!(
            reasons(&s),
            [("extra-substituters", &IgnoreReason::Restricted)]
        );
        // A trailing slash on the client side does not match a slashless daemon entry.
        let mut d = daemon();
        d.substituters = vec!["https://noslash.example".into()];
        let s = apply_client_options(
            &d,
            &opts(&[("substituters", "https://noslash.example/")]),
            false,
        );
        assert!(s.settings.substituters.is_empty());
    }

    #[test]
    fn trusted_rules() {
        let s = apply_client_options(
            &daemon(),
            &opts(&[
                ("substituters", "https://anything.example"),
                ("extra-trusted-public-keys", "k:1"),
                ("build-timeout", "5"),
                ("require-sigs", "nope"),
                ("trusted-users", "eve"),
                ("pure-eval", "false"),
                ("no-such-setting", "1"),
                ("extra-experimental-features", "flakes"),
            ]),
            true,
        );
        let st = &s.settings;
        assert_eq!(st.substituters, ["https://anything.example"]);
        assert_eq!(
            st.trusted_public_keys.last().map(String::as_str),
            Some("k:1")
        );
        assert_eq!(st.timeout, 5);
        assert!(st.require_sigs);
        assert_eq!(st.trusted_users, ["root"]);
        assert_eq!(
            reasons(&s),
            [
                (
                    "extra-experimental-features",
                    &IgnoreReason::NotStoreSetting
                ),
                ("no-such-setting", &IgnoreReason::NotStoreSetting),
                ("pure-eval", &IgnoreReason::NotStoreSetting),
                (
                    "require-sigs",
                    &IgnoreReason::InvalidValue(
                        "Boolean setting 'require-sigs' has invalid value 'nope'".into()
                    )
                ),
                ("trusted-users", &IgnoreReason::NotStoreSetting),
            ]
        );
        let warned: Vec<_> = s
            .ignored
            .iter()
            .filter(|i| i.warn_client())
            .map(|i| i.name.as_str())
            .collect();
        assert_eq!(warned, ["require-sigs"]);
    }

    #[test]
    fn special_names_for_everyone() {
        for trusted in [false, true] {
            let s = apply_client_options(
                &daemon(),
                &opts(&[
                    ("ssh-auth-sock", "/tmp/x"),
                    ("experimental-features", "flakes"),
                    ("plugin-files", "/x.so"),
                ]),
                trusted,
            );
            assert_eq!(
                reasons(&s),
                [
                    ("experimental-features", &IgnoreReason::ExperimentalFeatures),
                    ("plugin-files", &IgnoreReason::PluginFiles),
                    ("ssh-auth-sock", &IgnoreReason::Obsolete),
                ]
            );
            let warned: Vec<_> = s.ignored.iter().filter(|i| i.warn_client()).collect();
            assert_eq!(warned.len(), 1);
            assert!(
                warned[0]
                    .message()
                    .starts_with("Ignoring the client-specified plugin-files.")
            );
        }
    }

    #[test]
    fn duplicate_override_first_wins() {
        let s = apply_client_options(
            &daemon(),
            &opts(&[("timeout", "1"), ("timeout", "2")]),
            false,
        );
        assert_eq!(s.settings.timeout, 1);
    }

    #[test]
    fn decision_22_max_jobs() {
        let d = daemon();
        let mut o = opts(&[]);
        // Trusted or not, the fixed field is the request's share, clamped
        // to the daemon's (a `-j1` C++ client gets 1), as upstream applies
        // it for every client (Decision 40 (c), corrected 2026-12-28).
        for trusted in [false, true] {
            for (v, want) in [(1, 1), (2, 2), (3, 3), (8, 8), (100, 8)] {
                o.max_build_jobs = v;
                let s = apply_client_options(&d, &o, trusted);
                assert_eq!(s.settings.max_jobs, want, "trusted {trusted} -j{v}");
                assert!(!s.local_builds_disabled());
                let clamped =
                    (v > 8).then_some(("max-jobs", &IgnoreReason::Clamped { effective: 8 }));
                assert_eq!(reasons(&s), clamped.into_iter().collect::<Vec<_>>());
            }
        }
        // `auto` is the daemon's max-jobs, whatever the CPU count.
        let s = apply_client_options(&d, &opts(&[("max-jobs", "auto")]), true);
        assert_eq!(s.settings.max_jobs, 8);
        assert!(s.ignored.is_empty());
        // An explicit override is clamped and reported (not to the client).
        let s = apply_client_options(&d, &opts(&[("max-jobs", "100")]), true);
        assert_eq!(s.settings.max_jobs, 8);
        assert_eq!(
            reasons(&s),
            [("max-jobs", &IgnoreReason::Clamped { effective: 8 })]
        );
        assert!(!s.ignored[0].warn_client());
        let s = apply_client_options(&d, &opts(&[("max-jobs", "2")]), true);
        assert_eq!(s.settings.max_jobs, 2);
        o.max_build_jobs = 0;
        let s = apply_client_options(&d, &o, false);
        assert_eq!(s.settings.max_jobs, 0);
        assert!(s.local_builds_disabled());
        // Through the overrides map (trusted only), still clamped.
        let mut o = opts(&[("max-jobs", "64")]);
        o.max_build_jobs = 1;
        let s = apply_client_options(&d, &o, true);
        assert_eq!(s.settings.max_jobs, 8);
        let s = apply_client_options(&d, &opts(&[("max-jobs", "0")]), true);
        assert!(s.local_builds_disabled());
        // Untrusted: the map entry is restricted, the fixed field applies.
        let s = apply_client_options(&d, &opts(&[("max-jobs", "0")]), false);
        assert_eq!(s.settings.max_jobs, 1);
        assert_eq!(reasons(&s), [("max-jobs", &IgnoreReason::Restricted)]);
        let s = apply_client_options(&d, &opts(&[("max-jobs", "auto")]), false);
        assert_eq!(s.settings.max_jobs, 1);
        assert_eq!(reasons(&s), [("max-jobs", &IgnoreReason::Restricted)]);
        // A daemon with max-jobs = 0 stays at 0.
        let mut d0 = d.clone();
        d0.max_jobs = 0;
        assert!(apply_client_options(&d0, &opts(&[]), true).local_builds_disabled());
    }

    #[test]
    fn decision_22_cores() {
        let mut d = daemon();
        let mut o = opts(&[]);
        for (client, daemon_cores, want) in [(0, 4, 4), (2, 4, 2), (16, 4, 4), (0, 0, 0), (3, 0, 3)]
        {
            d.cores = daemon_cores;
            o.build_cores = client;
            // The fixed field, as upstream, for every client.
            for trusted in [false, true] {
                let s = apply_client_options(&d, &o, trusted);
                assert_eq!(
                    u64::from(s.settings.cores),
                    want,
                    "client {client} daemon {daemon_cores} trusted {trusted}"
                );
            }
        }
        d.cores = 4;
        let s = apply_client_options(&d, &opts(&[("cores", "32")]), true);
        assert_eq!(s.settings.cores, 4);
        assert_eq!(
            reasons(&s),
            [("cores", &IgnoreReason::Clamped { effective: 4 })]
        );
    }

    #[test]
    fn decision_22_substitution_jobs() {
        let d = daemon();
        let s = apply_client_options(&d, &opts(&[("max-substitution-jobs", "4")]), true);
        assert_eq!(s.settings.max_substitution_jobs, 4);
        let s = apply_client_options(&d, &opts(&[("substitution-max-jobs", "64")]), true);
        assert_eq!(s.settings.max_substitution_jobs, 16);
        let s = apply_client_options(&d, &opts(&[("max-substitution-jobs", "4")]), false);
        assert_eq!(s.settings.max_substitution_jobs, 16);
        assert_eq!(
            reasons(&s),
            [("max-substitution-jobs", &IgnoreReason::Restricted)]
        );
    }

    #[test]
    fn store_ref_matching() {
        let allowed = [StoreRef::parse("https://a/"), StoreRef::parse("daemon")];
        assert!(StoreRef::parse("https://a").trusted_by(&allowed));
        assert!(StoreRef::parse("https://a/").trusted_by(&allowed));
        assert!(StoreRef::parse("daemon").trusted_by(&allowed));
        assert!(!StoreRef::parse("https://a?x=1").trusted_by(&allowed));
        assert!(!StoreRef::parse("http://a/").trusted_by(&allowed));
    }
}
