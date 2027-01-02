//! Typed daemon settings with upstream names, aliases, defaults and value
//! parsing.
//!
//! Upstream declares these across `nix:src/libstore/include/nix/store/`
//! `globals.hh`, `local-settings.hh`, `worker-settings.hh`,
//! `filetransfer.hh` and (for `trusted-users`/`allowed-users`)
//! `nix:src/nix/unix/daemon.cc`; value parsing is in
//! `nix:src/libutil/configuration.cc` and `nix:src/libstore/globals.cc`.

use std::collections::BTreeMap;

/// Which upstream `Config` object owns a setting. Only [`Scope::Store`]
/// settings can be changed by a client's `SetOptions`: upstream applies
/// overrides with `settings.set(…)` and `fileTransferSettings.set(…)` only
/// (`nix:src/libstore/daemon.cc`, `ClientSettings::apply`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// libstore `Settings` (incl. local, worker, log-file and narinfo-cache
    /// settings) or `fileTransferSettings`.
    Store,
    /// Any other global config of the `nix` binary: `AuthorizationSettings`
    /// in the daemon, evaluator, fetcher, flake, logger and
    /// experimental-feature settings, and a few command-local ones.
    Other,
}

/// Static description of a known setting.
#[derive(Debug, Clone, Copy)]
pub struct SettingInfo {
    /// Canonical name.
    pub name: &'static str,
    /// Deprecated alternative names (`Setting` `aliases`).
    pub aliases: &'static [&'static str],
    /// Owning config.
    pub scope: Scope,
    /// Whether `extra-<name>` appends (list, set and map types upstream).
    pub appendable: bool,
}

const fn s(name: &'static str, aliases: &'static [&'static str], appendable: bool) -> SettingInfo {
    SettingInfo {
        name,
        aliases,
        scope: Scope::Store,
        appendable,
    }
}

const fn o(name: &'static str, aliases: &'static [&'static str], appendable: bool) -> SettingInfo {
    SettingInfo {
        name,
        aliases,
        scope: Scope::Other,
        appendable,
    }
}

/// Every global setting of upstream Nix 2.37 (names and aliases from the
/// headers listed in the module docs, plus `libexpr`, `libfetchers`,
/// `libflake`, `libcmd`, `libmain/plugin.cc` and `libutil/logging.hh`).
/// Names not in this table produce an "unknown setting" warning.
pub static KNOWN_SETTINGS: &[SettingInfo] = &[
    // nix:src/nix/unix/daemon.cc AuthorizationSettings
    o("trusted-users", &[], true),
    o("allowed-users", &[], true),
    // nix:src/libstore/include/nix/store/globals.hh
    s("keep-build-log", &["build-keep-log"], false),
    s("compress-build-log", &["build-compress-log"], false),
    s("narinfo-cache-negative-ttl", &[], false),
    s("narinfo-cache-positive-ttl", &[], false),
    s("narinfo-cache-meta-ttl", &[], false),
    s("store", &[], false),
    s("use-sqlite-wal", &[], false),
    s("keep-failed", &[], false),
    s("print-missing", &[], false),
    s("system", &[], false),
    s("trusted-public-keys", &["binary-cache-public-keys"], true),
    s("secret-key-files", &[], true),
    s("require-sigs", &[], false),
    s("extra-platforms", &[], true),
    s("system-features", &[], true),
    s("trusted-substituters", &["trusted-binary-caches"], true),
    s("use-xdg-base-directories", &[], false),
    s("warn-large-path-threshold", &[], false),
    // nix:src/libstore/include/nix/store/local-settings.hh
    s("keep-outputs", &["gc-keep-outputs"], false),
    s("keep-derivations", &["gc-keep-derivations"], false),
    s("min-free", &[], false),
    s("max-free", &[], false),
    s("min-free-check-interval", &[], false),
    s("gc-reserved-space", &[], false),
    s("cores", &["build-cores"], false),
    s("fsync-metadata", &[], false),
    s("fsync-store-paths", &[], false),
    s("sync-before-registering", &[], false),
    s("auto-optimise-store", &[], false),
    s("allow-symlinked-store", &[], false),
    s("build-users-group", &[], false),
    s("auto-allocate-uids", &[], false),
    s("start-id", &[], false),
    s("id-count", &[], false),
    s("use-cgroups", &[], false),
    s("sandbox", &["build-use-chroot", "build-use-sandbox"], false),
    s(
        "sandbox-paths",
        &["build-chroot-dirs", "build-sandbox-paths"],
        true,
    ),
    s("sandbox-fallback", &[], false),
    s("require-drop-supplementary-groups", &[], false),
    s("sandbox-dev-shm-size", &[], false),
    s("sandbox-build-dir", &[], false),
    s("build-dir", &[], false),
    s("allowed-impure-host-deps", &[], true),
    s("darwin-log-sandbox-violations", &[], false),
    s("run-diff-hook", &[], false),
    s("diff-hook", &[], false),
    s("pre-build-hook", &[], false),
    s("filter-syscalls", &[], false),
    s("allow-new-privileges", &[], false),
    s("ignored-acls", &[], true),
    s("impure-env", &[], true),
    s("hashed-mirrors", &[], true),
    s("external-builders", &[], false),
    s("nar-buffer-size", &[], false),
    // nix:src/libstore/include/nix/store/worker-settings.hh
    s("keep-going", &[], false),
    s("fallback", &["build-fallback"], false),
    s("log-lines", &[], false),
    s("max-jobs", &["build-max-jobs"], false),
    s("max-substitution-jobs", &["substitution-max-jobs"], false),
    s("max-silent-time", &["build-max-silent-time"], false),
    s("timeout", &["build-timeout"], false),
    s("build-hook", &[], true),
    s("build-hook-kill-timeout", &[], false),
    s("builders", &[], false),
    s("always-allow-substitutes", &[], false),
    s("builders-use-substitutes", &[], false),
    s("substitute", &["build-use-substitutes"], false),
    s("substituters", &["binary-caches"], true),
    s("max-build-log-size", &["build-max-log-size"], false),
    s("build-poll-interval", &[], false),
    s("post-build-hook", &[], false),
    // nix:src/libstore/include/nix/store/filetransfer.hh
    s("connect-timeout", &[], false),
    s(
        "http-connections",
        &["binary-caches-parallel-connections"],
        false,
    ),
    s("http2", &[], false),
    s("http3", &[], false),
    s("user-agent-suffix", &[], false),
    s("netrc-file", &[], false),
    s("ssl-cert-file", &[], false),
    s("download-speed", &[], false),
    s("stalled-download-timeout", &[], false),
    s("download-buffer-size", &[], false),
    s("filetransfer-retry-attempts", &["download-attempts"], false),
    s("filetransfer-retry-delay", &[], false),
    s("filetransfer-retry-delay-rate-limited", &[], false),
    s("filetransfer-retry-jitter", &[], false),
    s("filetransfer-retry-max-delay", &[], false),
    // nix:src/libutil/include/nix/util/configuration.hh, logging.hh, archive.cc, fs-sink.cc
    o("experimental-features", &[], true),
    o("show-trace", &[], false),
    o("json-log-path", &[], false),
    o("use-case-hack", &[], false),
    o("preallocate-contents", &[], false),
    // nix:src/libmain/plugin.cc
    o("plugin-files", &[], true),
    // nix:src/libexpr/include/nix/expr/eval-settings.hh
    o("abort-on-warn", &[], false),
    o("allowed-uris", &[], true),
    o("allow-import-from-derivation", &[], false),
    o("allow-unsafe-native-code-during-evaluation", &[], false),
    o("debugger-on-trace", &[], false),
    o("debugger-on-warn", &[], false),
    o("eval-attrset-update-layer-merge-threshold", &[], false),
    o("eval-attrset-update-layer-ratio", &[], false),
    o(
        "eval-attrset-update-layer-size-threshold",
        &["eval-attrset-update-layer-rhs-threshold"],
        false,
    ),
    o("eval-cache", &[], false),
    o("eval-profile-file", &[], false),
    o("eval-profiler", &[], false),
    o("eval-profiler-frequency", &[], false),
    o("eval-system", &[], false),
    o("ignore-try", &[], false),
    o("lint-absolute-path-literals", &[], false),
    o("lint-short-path-literals", &[], false),
    o("lint-url-literals", &[], false),
    o("max-call-depth", &[], false),
    o("nix-path", &[], true),
    o("pure-eval", &[], false),
    o("restrict-eval", &[], false),
    o("trace-function-calls", &[], false),
    o("trace-import-from-derivation", &[], false),
    o("trace-verbose", &[], false),
    // nix:src/libfetchers/include/nix/fetchers/fetch-settings.hh
    o("access-tokens", &[], true),
    o("allow-dirty", &[], false),
    o("allow-dirty-locks", &[], false),
    o("flake-registry", &[], false),
    o("tarball-ttl", &[], false),
    o("trust-tarballs-from-git-forges", &[], false),
    o("warn-dirty", &[], false),
    // nix:src/libflake/include/nix/flake/settings.hh
    o("accept-flake-config", &[], false),
    o(
        "commit-lock-file-summary",
        &["commit-lockfile-summary"],
        false,
    ),
    o("use-registries", &[], false),
    // nix:src/libcmd/include/nix/cmd/compatibility-settings.hh, nix/*.cc
    o("nix-shell-always-looks-for-shell-nix", &[], false),
    o("nix-shell-shebang-arguments-relative-to-script", &[], false),
    o("keep-env-derivations", &["env-keep-derivations"], false),
    o("upgrade-nix-store-path-url", &[], false),
    o("bash-prompt", &[], false),
    o("bash-prompt-prefix", &[], false),
    o("bash-prompt-suffix", &[], false),
    // ekabuild's own (docs/m3-design.md §3.2): CPU tokens of the
    // daemon-wide build pool; default: the CPUs this process may use.
    s("build-cpus", &[], false),
    // ekabuild's own: CAS retention and pack compaction
    // (docs/m1-design.md "CAS reclamation"). Daemon-wide (`Other`), so no
    // client can override them.
    o("cas-retention-period", &[], false),
    o("cas-retention-max-size", &[], false),
    // ekabuild's own: the GC (Decision 42 (j)). Daemon-wide.
    o("gc-trash", &[], false),
    o("gc-mark", &[], false),
    o("gc-retention-period", &[], false),
    o("gc-retention-max-size", &[], false),
    o("gc-retention-unsubstitutable", &[], false),
    o("cas-compaction-dead-percent", &[], false),
    o("cas-compact-on-gc", &[], false),
    // ekabuild's own: chunk-level substitution and the cold tier
    // (docs/m4-design.md §5–6, Decision 30). `cas-substitution` and
    // `cas-cold-tier` are store settings, so a trusted client may turn
    // them off for its session (C++ clients cannot send them: they only
    // forward settings they know); the others are daemon-wide.
    s("cas-substitution", &[], false),
    s("cas-cold-tier", &[], false),
    o("cas-prefer-chunked", &[], false),
    o("cas-fetch-connections", &[], false),
    o("cas-min-free", &[], false),
    // ekabuild's own: how long CAS objects written by an abandoned ingest
    // or push stay pending (docs/concerns.md #80). Daemon-wide.
    o("cas-pending-expiry", &[], false),
    // ekabuild's own: the opt-in HTTP cache endpoint (docs/m4-design.md
    // §5.5, WP6). Daemon-wide.
    o("cas-serve-listen", &[], false),
    o("cas-serve-secret-key-file", &[], false),
    o("cas-serve-push-token-file", &[], false),
    o("cas-serve-delta-max-size", &[], false),
    // Determinate Nix (Decision 42 (i)): what a `build` provenance record
    // says (`det:src/libstore/include/nix/store/worker-settings.hh:386-400`;
    // `host-name` defaults to the machine's host name). Daemon-wide.
    o("host-name", &[], false),
    o("build-provenance-tags", &[], true),
    // ekabuild's own: the nix-grpc-store `NixRemote` front-end (M7f WP16,
    // docs/m7-design.md §7 item 4). Daemon-wide.
    o("grpc-listen", &[], false),
    // ekabuild: `memory.max` of each build's cgroup (with `use-cgroups`).
    o("build-memory-max", &[], false),
    // ekabuild's own: memory admission (Decision 42 (e), concern 227).
    // `build-memory-admission` (bool, default `false`): a local build whose
    // estimated peak memory (the largest `memory.peak` of its recent runs
    // in the build history, which needs `use-cgroups`) exceeds the free
    // memory (`MemAvailable`) minus `build-memory-headroom` and minus the
    // unused part of the running builds' estimates waits for memory; a
    // build without an estimate, or with nothing else running, is admitted
    // as without it. `build-memory-headroom` (bytes with an optional
    // `K`/`M`/`G`/`T` suffix, default `0`): memory kept free. Daemon-wide.
    o("build-memory-admission", &[], false),
    o("build-memory-headroom", &[], false),
    // ekabuild's own: the network of fixed-output and impure builds
    // (Decision 27, docs/m7-design.md M7b WP6): `host` or `pasta` (unset:
    // `pasta` when found, else `host` with a startup warning), and where
    // `pasta` is (named as Lix's). Daemon-wide, so no client can change them.
    o("fod-network", &[], false),
    o("pasta-path", &[], false),
    // ekabuild's own: Landlock filesystem rules for sandboxed builds
    // (concern 237; off, as upstream, since they forbid nested mounts).
    // Daemon-wide, so no client can change it.
    o("sandbox-landlock-filesystem", &[], false),
    // ekabuild's own: per-machine policy for `builders` (docs/m5-design.md
    // §5, §7, Decision 33). Daemon-wide, so no client can relax it.
    o("builder-trust", &[], true),
    o("builder-keys", &[], true),
    // ekabuild's own: remote building and copy-back (docs/m5-design.md §2–§7,
    // [`RemoteBuildSettings`]). Daemon-wide, so no client can change them.
    o("keep-intermediates", &[], false),
    o("keep-intermediates-max-size", &[], false),
    o("remote-upload-secret-key-file", &[], false),
    o("remote-inventory-ttl", &[], false),
    o("remote-max-delay", &[], false),
    o("remote-transfer-connections", &[], false),
    o("remote-upload-bandwidth", &[], false),
    o("remote-pin-rotate", &[], false),
    o("remote-pin-lease", &[], false),
    o("remote-transient-retries", &[], false),
    o("remote-quarantine", &[], false),
    o("remote-trusted-only", &[], true),
    o("remote-orchestrator-max-slots", &[], false),
    o("remote-idle-timeout", &[], false),
    o("remote-query-missing-threshold", &[], false),
    o("remote-defer-substitution", &[], false),
    o("remote-chunk-affinity", &[], false),
    o("placement-estimates", &[], false),
    o("speculative", &[], false),
    o("speculative-max-share", &[], false),
    o("speculative-critical-slowdown", &[], false),
    o("remote-reconnect-cost", &[], false),
    // ekabuild's own: ekabuildd peers over iroh (docs/m6-design.md §2.5,
    // [`PeerSettings`]). Daemon-wide.
    o("peer-listen", &[], false),
    o("peer-relays", &[], false),
    o("peer-allow", &[], true),
    o("peer-max-streams", &[], false),
    o("peer-pending-quota", &[], false),
    o("peer-bandwidth", &[], false),
    o("peer-max-ops", &[], false),
    o("peer-handshake-rate", &[], false),
    o("peer-handshake-burst", &[], false),
    // ekabuild's own: dial-in builders (docs/m8-dialin-design.md §5,
    // [`DialinSettings`]). Daemon-wide.
    o("dialin", &[], false),
    o("dialin-heartbeat", &[], false),
    o("dialin-heartbeat-misses", &[], false),
    o("dialin-token-file", &[], false),
    o("dialin-max-jobs", &[], false),
    o("dialin-speed-factor", &[], false),
    o("dialin-drain-timeout", &[], false),
    // ekabuild's own: slot reservations and fair share across orchestrators
    // (docs/m7-design.md §5.2, M7d WP13). Daemon-wide.
    o("peer-reservations", &[], false),
    o("peer-share", &[], true),
    o("peer-reserve-ttl", &[], false),
    o("local-reserved-slots", &[], false),
    // ekabuild's own: per-build subuids (docs/m7-design.md §2.2, M7a,
    // [`BuildUidSettings`]). Daemon-wide.
    o("build-uid-broker", &[], false),
    o("build-subuid-range", &[], false),
    o("build-subgid-range", &[], false),
    o("build-subuid-slots", &[], false),
    o("build-userns-socket", &[], false),
    o("build-userns-spawn", &[], false),
    o("build-userns-hold", &[], false),
    // Upstream's local-store `use-roots-daemon`
    // (`nix:src/libstore/include/nix/store/local-store.hh`): runtime roots
    // from `nix store roots-daemon` on `<state>/gc-roots-socket/socket`
    // instead of `/proc`, which an unprivileged daemon cannot fully read
    // (concern 36, M7a D2).
    o("use-roots-daemon", &[], false),
    // ekabuild's own: with `use-roots-daemon`, the roots daemon is
    // `ekabuild-roots`, which also serves every permanent root's target
    // (resolved as root) and marks a complete reply, so potential roots
    // the daemon cannot read do not stop a deleting GC (concern 221).
    o("roots-daemon-permanent-roots", &[], false),
];

/// Whether `name` (canonical) is one of ekabuild's own settings, which
/// upstream Nix does not know (it would warn "unknown setting"), or a
/// store-URI parameter (`use-roots-daemon`) rather than a global setting.
pub fn is_ekabuild_only(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "build-cpus",
        "grpc-listen",
        "build-memory-max",
        "build-memory-admission",
        "build-memory-headroom",
        "fod-network",
        "pasta-path",
        "sandbox-landlock-filesystem",
        "builder-trust",
        "builder-keys",
        "placement-estimates",
        "local-reserved-slots",
        "build-uid-broker",
        "use-roots-daemon",
        "roots-daemon-permanent-roots",
    ];
    const PREFIXES: &[&str] = &[
        "cas-",
        "keep-intermediates",
        "remote-",
        "speculative",
        "peer-",
        "dialin",
        "build-subuid-",
        "build-subgid-",
        "build-userns-",
    ];
    EXACT.contains(&name) || PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Upstream's global `Setting<bool>`s (canonical names): as command-line
/// flags they take no value, `--<name>` sets and `--no-<name>` clears them
/// (`BaseSetting<bool>::convertToArg`, `nix:src/libutil/configuration.cc`).
const BOOL_SETTINGS: &[&str] = &[
    "abort-on-warn",
    "accept-flake-config",
    "allow-dirty",
    "allow-dirty-locks",
    "allow-import-from-derivation",
    "allow-new-privileges",
    "allow-symlinked-store",
    "allow-unsafe-native-code-during-evaluation",
    "always-allow-substitutes",
    "auto-allocate-uids",
    "auto-optimise-store",
    "builders-use-substitutes",
    "compress-build-log",
    "darwin-log-sandbox-violations",
    "debugger-on-trace",
    "debugger-on-warn",
    "eval-cache",
    "fallback",
    "filetransfer-retry-jitter",
    "filter-syscalls",
    "fsync-metadata",
    "fsync-store-paths",
    "http2",
    "http3",
    "ignore-try",
    "keep-build-log",
    "keep-derivations",
    "keep-env-derivations",
    "keep-failed",
    "keep-going",
    "keep-outputs",
    "nix-shell-always-looks-for-shell-nix",
    "nix-shell-shebang-arguments-relative-to-script",
    "preallocate-contents",
    "print-missing",
    "pure-eval",
    "require-drop-supplementary-groups",
    "require-sigs",
    "restrict-eval",
    "run-diff-hook",
    "sandbox-fallback",
    "show-trace",
    "substitute",
    "sync-before-registering",
    "trace-function-calls",
    "trace-import-from-derivation",
    "trace-verbose",
    "trust-tarballs-from-git-forges",
    "use-cgroups",
    "use-registries",
    "use-sqlite-wal",
    "use-xdg-base-directories",
    "warn-dirty",
];

/// A setting as a command-line flag (`Config::convertToArgs`), as
/// `nix-daemon` accepts them (`MixCommonArgs`, `nix:src/libmain/common-args.cc`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingFlag {
    /// A flag without a value: `--<bool>`, `--no-<bool>`, and for
    /// `sandbox` also `--relaxed-sandbox`. Sets `name` to `value`.
    Set { name: String, value: &'static str },
    /// `--<name> VALUE` or `--extra-<name> VALUE` (`name` as to pass to
    /// [`DaemonSettings::set`]).
    WithValue { name: String },
}

/// The setting flag `flag` (with its leading `--`), if it is one.
pub fn setting_flag(flag: &str) -> Option<SettingFlag> {
    let rest = flag.strip_prefix("--")?;
    let flagless = |i: &SettingInfo| i.name == "sandbox" || BOOL_SETTINGS.contains(&i.name);
    let set = |i: &SettingInfo, value| {
        Some(SettingFlag::Set {
            name: i.name.to_owned(),
            value,
        })
    };
    if rest == "relaxed-sandbox" {
        return set(lookup("sandbox")?, "relaxed");
    }
    if let Some((i, append)) = resolve(rest) {
        return if append {
            Some(SettingFlag::WithValue {
                name: format!("extra-{}", i.name),
            })
        } else if flagless(i) {
            set(i, "true")
        } else {
            Some(SettingFlag::WithValue {
                name: i.name.to_owned(),
            })
        };
    }
    let i = lookup(rest.strip_prefix("no-")?).filter(|i| flagless(i))?;
    set(i, "false")
}

/// `string2IntWithUnitPrefix` (`nix:src/libutil/include/nix/util/util.hh`):
/// an integer with an optional `K`, `M`, `G` or `T` suffix (powers of 1024).
pub fn parse_int_with_unit_prefix(s: &str) -> Result<u64, String> {
    let (digits, mult) = match s.chars().last() {
        Some(c) if c.is_ascii_alphabetic() => {
            let m: u64 = match c.to_ascii_uppercase() {
                'K' => 1 << 10,
                'M' => 1 << 20,
                'G' => 1 << 30,
                'T' => 1 << 40,
                u => return Err(format!("invalid unit specifier '{u}'")),
            };
            (&s[..s.len() - 1], m)
        }
        _ => (s, 1),
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .ok_or_else(|| format!("'{digits}' is not an integer"))
}

/// Look up a setting by canonical name or alias (exact match, no `extra-`).
pub fn lookup(name: &str) -> Option<&'static SettingInfo> {
    KNOWN_SETTINGS
        .iter()
        .find(|i| i.name == name || i.aliases.contains(&name))
}

/// Resolve a name as upstream `Config::set`: an exact name or alias first,
/// then `extra-<name>` for an appendable setting. Returns the setting and
/// whether this is an append.
pub fn resolve(name: &str) -> Option<(&'static SettingInfo, bool)> {
    if let Some(i) = lookup(name) {
        return Some((i, false));
    }
    let base = name.strip_prefix("extra-")?;
    lookup(base).filter(|i| i.appendable).map(|i| (i, true))
}

/// An invalid setting value. Messages are upstream's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ValueError {
    /// `BaseSetting<bool>::parse`.
    #[error("Boolean setting '{0}' has invalid value '{1}'")]
    Bool(String, String),
    /// `BaseSetting<T>::parse` for integers.
    #[error("setting '{0}' has invalid value '{1}'")]
    Int(String, String),
    /// `BaseSetting<SandboxMode>::parse`.
    #[error("option '{0}' has invalid value '{1}'")]
    Sandbox(String, String),
    /// `MaxBuildJobsSetting::parse`.
    #[error("configuration setting '{0}' should be 'auto' or an integer")]
    MaxJobs(String),
    /// An ekabuild setting with a structured value.
    #[error("setting '{0}' has invalid value '{1}': {2}")]
    Invalid(String, String, String),
    /// A JSON-valued setting (`BaseSetting<ExternalBuilders>::parse`,
    /// `nix:src/libstore/globals.cc`).
    #[error("parsing setting '{0}': {1}")]
    Parse(String, String),
}

/// Upstream's `SANDBOX_SHELL`, the default `sandbox-paths` entry
/// `/bin/sh=<shell>` (`nix:src/libstore/globals.cc`): the daemon's
/// `EKABUILD_SANDBOX_SHELL` environment variable, else the value of that
/// variable when ekabuild was built (`nix/package.nix` sets a static
/// busybox), else none.
pub fn default_sandbox_shell() -> Option<String> {
    std::env::var("EKABUILD_SANDBOX_SHELL")
        .ok()
        .or_else(|| option_env!("EKABUILD_SANDBOX_SHELL").map(str::to_owned))
        .filter(|s| !s.is_empty())
}

/// The `sandbox` setting (`SandboxMode`, `nix:src/libstore/globals.cc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    /// `true`.
    Enabled,
    /// `relaxed`: derivations may opt out with `__noChroot`.
    Relaxed,
    /// `false`.
    Disabled,
}

impl SandboxMode {
    /// Upstream's string form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "true",
            Self::Relaxed => "relaxed",
            Self::Disabled => "false",
        }
    }
}

/// `keep-intermediates` (`docs/m5-design.md` §4.2): which remote outputs
/// are copied home without home demand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeepIntermediates {
    /// Only requested outputs and inputs of local builds (Decision 8).
    #[default]
    None,
    /// Also every output up to `keep-intermediates-max-size`.
    Small,
    /// Every remote output.
    All,
}

impl KeepIntermediates {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Small => "small",
            Self::All => "all",
        }
    }
}

/// ekabuild's remote-building settings (`docs/m5-design.md` §7). All are
/// daemon-wide; durations are in seconds (`parse_duration` forms), sizes
/// and bandwidths in bytes (`K`/`M`/`G`/`T` suffixes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteBuildSettings {
    /// `keep-intermediates` (default `none`).
    pub keep_intermediates: KeepIntermediates,
    /// `keep-intermediates-max-size` (default 16M): the `small` limit on
    /// an output's NAR size.
    pub keep_intermediates_max_size: u64,
    /// `remote-upload-secret-key-file` (default empty): signs uploaded
    /// input-addressed paths for untrusted remotes (§4.1).
    pub upload_secret_key_file: String,
    /// `remote-inventory-ttl` (default 10m; halved for `ssh://`).
    pub inventory_ttl: u64,
    /// `remote-max-delay` (default 10m): the delay cap of placement.
    pub max_delay: u64,
    /// `remote-transfer-connections` (default 2, at least 1) per machine.
    pub transfer_connections: u32,
    /// `remote-upload-bandwidth` (default 0: unlimited), bytes/s.
    pub upload_bandwidth: u64,
    /// `remote-pin-rotate` (default 30m).
    pub pin_rotate: u64,
    /// `remote-pin-lease` (default 15m): how long an ekabuildd builder
    /// keeps a disconnected orchestrator's temp roots.
    pub pin_lease: u64,
    /// `remote-transient-retries` (default 2): re-runs elsewhere after a
    /// remote `TransientFailure`.
    pub transient_retries: u32,
    /// `remote-quarantine` (default 1h) after a failed import check.
    pub quarantine: u64,
    /// `remote-trusted-only` (default empty): derivation-name globs (`*`,
    /// `?`) that stay on `trusted` executors.
    pub trusted_only: Vec<String>,
    /// `remote-orchestrator-max-slots` (default 0: no cap): an ekabuildd
    /// builder's slots for remote orchestrators.
    pub orchestrator_max_slots: u32,
    /// `remote-idle-timeout` (default 5m): idle connections close.
    pub idle_timeout: u64,
    /// `remote-query-missing-threshold` (default 256M): closures above it
    /// are asked `QueryMissing` with `builders-use-substitutes`.
    pub query_missing_threshold: u64,
    /// `remote-defer-substitution` (default `false`, WP10).
    pub defer_substitution: bool,
    /// `remote-chunk-affinity` (default `true`): estimate an ekabuildd
    /// peer's missing bytes from chunk samples (`docs/m6-design.md` §5,
    /// M6c); `false` keeps M5's `narSize × (1 − ρ)` (the W5 baseline).
    pub chunk_affinity: bool,
    /// `placement-estimates = off | history` (default `off`,
    /// `docs/m7-design.md` §5.1, M7d): `true` for `history`: placement
    /// estimates run times from the build history (store migration v6)
    /// and learns machine speeds; `off` is M5's 60 s for every job.
    pub placement_estimates: bool,
    /// `speculative = off | stragglers | critical-path` (default `off`,
    /// `docs/m7-design.md` §6, M7e): second runs of stragglers (and of
    /// the critical-path head) on idle capacity.
    pub speculative: Speculative,
    /// `speculative-max-share` (default 0.1): the fraction of the fleet's
    /// slots speculative runs may hold at once (at least one), in
    /// thousandths.
    pub speculative_max_share: u32,
    /// `speculative-critical-slowdown` (default 1.5; concern 231): with
    /// `speculative = critical-path`, the head of the running frontier is
    /// hedged only when the second run is expected to finish within this
    /// multiple of its remaining time (1.0: only where it is expected to
    /// finish first). In thousandths.
    pub speculative_critical_slowdown: u32,
    /// `remote-reconnect-cost` (default 10s): a race that would cancel a
    /// run on a stock `ssh-ng` builder (closing its session) is started
    /// only when it saves more than this.
    pub reconnect_cost: u64,
}

/// `speculative` (`docs/m7-design.md` §6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Speculative {
    #[default]
    Off,
    Stragglers,
    CriticalPath,
}

impl Default for RemoteBuildSettings {
    fn default() -> Self {
        Self {
            keep_intermediates: KeepIntermediates::None,
            keep_intermediates_max_size: 16 << 20,
            upload_secret_key_file: String::new(),
            inventory_ttl: 600,
            max_delay: 600,
            transfer_connections: 2,
            upload_bandwidth: 0,
            pin_rotate: 1800,
            pin_lease: 900,
            transient_retries: 2,
            quarantine: 3600,
            trusted_only: Vec::new(),
            orchestrator_max_slots: 0,
            idle_timeout: 300,
            query_missing_threshold: 256 << 20,
            defer_substitution: false,
            chunk_affinity: true,
            placement_estimates: false,
            speculative: Speculative::Off,
            speculative_max_share: 100,
            speculative_critical_slowdown: 1500,
            reconnect_cost: 10,
        }
    }
}

impl RemoteBuildSettings {
    /// Whether derivation `name` matches a `remote-trusted-only` glob.
    pub fn is_trusted_only(&self, name: &str) -> bool {
        self.trusted_only.iter().any(|g| glob_match(g, name))
    }
}

/// Which relays an iroh endpoint uses (`peer-relays`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PeerRelays {
    /// `none` (the default): no home relay; no third party is contacted,
    /// except the relay a machine line names for its peer (`relay=`),
    /// when dialling that peer.
    #[default]
    None,
    /// `default`: n0's public relays.
    Default,
    /// These relay URLs.
    Urls(Vec<String>),
}

/// A role a peer may hold on this daemon (`peer-allow`,
/// `docs/m6-design.md` §2.5); enforced per operation by ekabuildd (§8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeerRole {
    /// May run builds here.
    Build,
    /// May read paths and objects here.
    Serve,
    /// Grants it signs are honoured here.
    Orchestrate,
}

impl PeerRole {
    /// Parse a role name.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "build" => Self::Build,
            "serve" => Self::Serve,
            "orchestrate" => Self::Orchestrate,
            _ => return None,
        })
    }

    /// The role name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Serve => "serve",
            Self::Orchestrate => "orchestrate",
        }
    }
}

/// ekabuildd peering over iroh (`docs/m6-design.md` §2.5). All
/// daemon-wide; peering is off unless `peer-listen` is set (the daemon
/// still dials `ekabuild://` machines).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSettings {
    /// `peer-listen` (default empty: no inbound peers): UDP addresses to
    /// bind, e.g. `[::]:7461` (space- or comma-separated).
    pub listen: Vec<std::net::SocketAddr>,
    /// `peer-relays` (default `none`): `none`, `default` or relay URLs.
    pub relays: PeerRelays,
    /// `peer-allow` (default empty): `<node-id>=<role>[,<role>…] …`, the
    /// peers admitted inbound; everyone else is refused at the handshake.
    pub allow: Vec<(String, std::collections::BTreeSet<PeerRole>)>,
    /// `peer-max-streams` (default 64, at least 1): concurrent streams
    /// (sessions) per peer connection, and per peer node across all its
    /// connections.
    pub max_streams: u32,
    /// `peer-pending-quota` (default 8G; `0`: unlimited): CAS bytes a
    /// peer may have pushed here that no adopted path refers to yet
    /// (`docs/m6-design.md` §8.3).
    pub pending_quota: u64,
    /// `peer-bandwidth` (default 0: unlimited), bytes/s: a token bucket per
    /// peer node for each direction of its sessions here, shared by all of
    /// them (`docs/m6-design.md` §8.3).
    pub bandwidth: u64,
    /// `peer-max-ops` (default 60000; `0`: unlimited): operations a peer
    /// may start per minute, over all its sessions.
    pub max_ops_per_minute: u64,
    /// `peer-handshake-rate` (default 60; `0`: unlimited): inbound
    /// handshakes admitted per minute from one source (an IPv4 address,
    /// an IPv6 /64, or a relayed node id), refilling a bucket of
    /// `peer-handshake-burst`; the rest are refused before any crypto
    /// (`docs/m6-design.md` §8.3).
    pub handshake_rate: u64,
    /// `peer-handshake-burst` (default 30, at least 1): handshakes one
    /// source may make at once.
    pub handshake_burst: u32,
    /// `peer-reservations = off | on` (default `off`, `docs/m7-design.md`
    /// §5.2, M7d): as a builder, offer `ekabuild-reserve-1` and admit
    /// peers' builds through the weighted DRF grant table; as an
    /// orchestrator, reserve a slot on ekabuildd builders before each
    /// build.
    pub reservations: bool,
    /// `peer-share` (default empty): `<node-id>=<weight> …`, the
    /// orchestrators' weights in the grant table (others weigh 1), in
    /// thousandths (`2` is 2000; at least 0.001).
    pub share: Vec<(String, u64)>,
    /// `peer-reserve-ttl` (default 10s): how long an unused grant, or a
    /// queued reservation nobody asks about, is kept; also the ttl an
    /// orchestrator asks for.
    pub reserve_ttl: u64,
    /// `local-reserved-slots` (default 0): build slots never granted to
    /// reservations (local clients keep strict priority on them, and on
    /// the slots their builds hold).
    pub local_reserved_slots: u32,
}

impl Default for PeerSettings {
    fn default() -> Self {
        Self {
            listen: Vec::new(),
            relays: PeerRelays::None,
            allow: Vec::new(),
            max_streams: 64,
            pending_quota: 8 << 30,
            bandwidth: 0,
            max_ops_per_minute: 60_000,
            handshake_rate: 60,
            handshake_burst: 30,
            reservations: false,
            share: Vec::new(),
            reserve_ttl: 10,
            local_reserved_slots: 0,
        }
    }
}

impl PeerSettings {
    /// The roles of `node_id` (lowercase hex), if it is allowed.
    pub fn roles(&self, node_id: &str) -> Option<std::collections::BTreeSet<PeerRole>> {
        let mut found: Option<std::collections::BTreeSet<PeerRole>> = None;
        for (id, roles) in &self.allow {
            if id == node_id {
                found.get_or_insert_with(Default::default).extend(roles);
            }
        }
        found
    }
}

/// Dial-in builders (`docs/m8-dialin-design.md` §5): the orchestrator's
/// side (`dialin`, heartbeats) and the builder's (`dialin-token-file`,
/// what it announces, the drain). All daemon-wide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialinSettings {
    /// `dialin` (default `false`): accept builders that dial in with a
    /// join token (needs `peer-listen`).
    pub enable: bool,
    /// `dialin-heartbeat` (default 10s, at least 1s): how often the
    /// orchestrator pings each dial-in builder.
    pub heartbeat: u64,
    /// `dialin-heartbeat-misses` (default 3, at least 1): failed pings in
    /// a row before a builder is removed.
    pub heartbeat_misses: u32,
    /// `dialin-token-file` (default empty): a file holding an
    /// `ekadialin1` token; the daemon joins that orchestrator at start.
    pub token_file: String,
    /// `dialin-max-jobs` (default 0: `max-jobs`): the slots a builder
    /// announces.
    pub max_jobs: u32,
    /// `dialin-speed-factor` (default 1, positive): the speed a builder
    /// announces, in thousandths (`2.5` is 2500; at least 0.001).
    pub speed_factor_milli: u32,
    /// `dialin-drain-timeout` (default 1h; `0`: no limit): how long a
    /// builder waits for its running builds when it leaves (SIGTERM,
    /// `ekabuild dialin leave`).
    pub drain_timeout: u64,
}

impl DialinSettings {
    /// `dialin-speed-factor` as a number.
    pub fn speed_factor(&self) -> f32 {
        self.speed_factor_milli as f32 / 1000.0
    }
}

impl Default for DialinSettings {
    fn default() -> Self {
        Self {
            enable: false,
            heartbeat: 10,
            heartbeat_misses: 3,
            token_file: String::new(),
            max_jobs: 0,
            speed_factor_milli: 1000,
            drain_timeout: 3600,
        }
    }
}

/// A `peer-share` value: `<node-id>=<weight> …`, weights positive, in
/// thousandths.
pub fn parse_peer_share(value: &str) -> Result<Vec<(String, u64)>, String> {
    crate::machines::parse_keyed(value, |v| {
        v.parse::<f64>()
            .ok()
            .filter(|w| w.is_finite() && *w > 0.0 && *w < 1e12)
            .map(|w| (w * 1000.0).round() as u64)
            .filter(|w| *w >= 1)
            .ok_or_else(|| format!("'{v}' is not a positive weight"))
    })
}

/// A `peer-allow` value.
pub fn parse_peer_allow(
    value: &str,
) -> Result<Vec<(String, std::collections::BTreeSet<PeerRole>)>, String> {
    crate::machines::parse_keyed(value, |v| {
        v.split(',')
            .map(|r| {
                PeerRole::parse(r).ok_or_else(|| {
                    format!("unknown peer role '{r}' (expected 'build', 'serve' or 'orchestrate')")
                })
            })
            .collect()
    })?
    .into_iter()
    .map(|(id, roles)| Ok((crate::machines::parse_node_id(&id)?, roles)))
    .collect()
}

/// A `peer-listen` value: socket addresses, space- or comma-separated.
pub fn parse_peer_listen(value: &str) -> Result<Vec<std::net::SocketAddr>, String> {
    value
        .split([' ', '\t', '\n', '\r', ','])
        .filter(|t| !t.is_empty())
        .map(|a| {
            a.parse()
                .map_err(|_| format!("'{a}' is not an address (want HOST:PORT, e.g. '[::]:7461')"))
        })
        .collect()
}

/// A `peer-relays` value.
pub fn parse_peer_relays(value: &str) -> Result<PeerRelays, String> {
    let words: Vec<&str> = tokens(value).collect();
    match words.as_slice() {
        [] | ["none"] => Ok(PeerRelays::None),
        ["default"] => Ok(PeerRelays::Default),
        urls => {
            for u in urls {
                if !(u.starts_with("https://") || u.starts_with("http://")) {
                    return Err(format!(
                        "'{u}' is not a relay URL (expected 'none', 'default' or http(s) URLs)"
                    ));
                }
            }
            Ok(PeerRelays::Urls(
                urls.iter().map(|u| (*u).to_owned()).collect(),
            ))
        }
    }
}

/// `*` (any run) and `?` (one character) glob matching.
pub fn glob_match(glob: &str, s: &str) -> bool {
    let (g, t): (Vec<char>, Vec<char>) = (glob.chars().collect(), s.chars().collect());
    let (mut gi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if gi < g.len() && (g[gi] == '?' || g[gi] == t[ti]) {
            gi += 1;
            ti += 1;
        } else if gi < g.len() && g[gi] == '*' {
            star = Some((gi, ti));
            gi += 1;
        } else if let Some((sg, st)) = star {
            gi = sg + 1;
            ti = st + 1;
            star = Some((sg, st + 1));
        } else {
            return false;
        }
    }
    g[gi..].iter().all(|c| *c == '*')
}

/// Settings relevant to the daemon, with upstream defaults.
///
/// `build-uid-broker` (ekabuild, M7a).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UidBrokerKind {
    /// Every build runs as the daemon's uid (upstream single-user mode).
    #[default]
    Single,
    /// Each sandboxed build runs as its own subordinate uid
    /// (`newuidmap`, `docs/m7-design.md` §2.2).
    Subuid,
}

impl UidBrokerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Subuid => "subuid",
        }
    }
}

/// The `build-uid-broker` family (ekabuild, M7a, `docs/m7-design.md` §2.2).
/// Daemon-wide.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildUidSettings {
    /// `build-uid-broker` (default `single`).
    pub broker: UidBrokerKind,
    /// `build-subuid-range` (`BASE:COUNT`; default empty: the daemon
    /// user's first range in `/etc/subuid`).
    pub subuid_range: Option<(u32, u32)>,
    /// `build-subgid-range` (as `build-subuid-range`, from `/etc/subgid`).
    pub subgid_range: Option<(u32, u32)>,
    /// `build-subuid-slots` (default 0: `max-jobs + 8`): one-id build
    /// slots, i.e. sandboxed builds that can run at once.
    pub slots: u32,
    /// `build-userns-socket` (default empty): where the sibling unit
    /// (`ekabuild-sandbox --userns-serve`, Decision 36) hands out the
    /// anchor user namespace.
    pub userns_socket: String,
    /// `build-userns-spawn` (default `false`): run `newuidmap` from the
    /// daemon itself (rootless and test daemons; impossible with
    /// `NoNewPrivileges`).
    pub userns_spawn: bool,
    /// `build-userns-hold` (seconds; default unset: 600; 0: off): with
    /// `build-userns-spawn`, how long a holder process serves the anchor
    /// a `--stdio` store server made to later ones of the same user after
    /// the last of them took it (concern 200). Long-running daemons keep
    /// their own anchor and neither leave nor adopt a holder.
    pub userns_hold: Option<u64>,
}

impl BuildUidSettings {
    /// `build-userns-hold` when unset.
    pub const DEFAULT_USERNS_HOLD: u64 = 600;
}

fn parse_id_range(name: &str, value: &str) -> Result<Option<(u32, u32)>, ValueError> {
    let v = value.trim();
    if v.is_empty() {
        return Ok(None);
    }
    let bad = || {
        ValueError::Invalid(
            name.to_owned(),
            value.to_owned(),
            "expected BASE:COUNT".to_owned(),
        )
    };
    let (b, n) = v.split_once(':').ok_or_else(bad)?;
    Ok(Some((
        b.parse().map_err(|_| bad())?,
        n.parse().map_err(|_| bad())?,
    )))
}

/// Known settings without a typed field are kept verbatim in [`Self::other`]
/// (their values are not validated, and `extra-…` appends to the stored
/// string rather than to upstream's built-in default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonSettings {
    /// `trusted-users` (default `root`); `@group` and `*` allowed.
    pub trusted_users: Vec<String>,
    /// `allowed-users` (default `*`); `@group` and `*` allowed.
    pub allowed_users: Vec<String>,
    /// `require-sigs` (default `true`).
    pub require_sigs: bool,
    /// `trusted-public-keys` (default the cache.nixos.org key).
    pub trusted_public_keys: Vec<String>,
    /// `secret-key-files` (default empty).
    pub secret_key_files: Vec<String>,
    /// `max-jobs` (default 1; `auto` is the number of CPUs). 0 means no
    /// local builds.
    pub max_jobs: u32,
    /// `cores` (default 0, meaning all available cores).
    pub cores: u32,
    /// `max-substitution-jobs` (default 16; values below 1 act as 1).
    pub max_substitution_jobs: u32,
    /// `sandbox` (default `true` on Linux).
    pub sandbox: SandboxMode,
    /// `build-users-group` (default `nixbld` when running as root, else
    /// empty).
    pub build_users_group: String,
    /// `max-silent-time` in seconds (default 0: no limit).
    pub max_silent_time: i64,
    /// `timeout` in seconds (default 0: no limit).
    pub timeout: i64,
    /// `build-poll-interval` in seconds (default 5).
    pub build_poll_interval: u32,
    /// `keep-failed` (default `false`).
    pub keep_failed: bool,
    /// `fsync-store-paths` (default `false`): every add is made durable
    /// before it returns, instead of by ekabuild's write-behind flusher
    /// (upstream: the path is fsynced before it is registered).
    pub fsync_store_paths: bool,
    /// `sync-before-registering` (default `false`): as
    /// `fsync-store-paths` for ekabuild.
    pub sync_before_registering: bool,
    /// `keep-going` (default `false`).
    pub keep_going: bool,
    /// `fallback` (default `false`).
    pub fallback: bool,
    /// `substitute` (default `true`).
    pub substitute: bool,
    /// `substituters` (default `https://cache.nixos.org/`).
    pub substituters: Vec<String>,
    /// `trusted-substituters` (default empty; a set upstream, deduplicated).
    pub trusted_substituters: Vec<String>,
    /// `builders` (default `@<conf_dir>/machines`).
    pub builders: String,
    /// `post-build-hook` (default empty).
    pub post_build_hook: String,
    /// `connect-timeout` in seconds (default 15).
    pub connect_timeout: u64,
    /// `keep-outputs` (default `false`).
    pub keep_outputs: bool,
    /// `keep-derivations` (default `true`).
    pub keep_derivations: bool,
    /// `min-free` in bytes (default 0).
    pub min_free: u64,
    /// `max-free` in bytes (default `i64::MAX`).
    pub max_free: u64,
    /// `min-free-check-interval` in seconds (default 5): how often the
    /// free space is checked for automatic GC.
    pub min_free_check_interval: u64,
    /// `narinfo-cache-negative-ttl` (default 3600).
    pub narinfo_cache_negative_ttl: u32,
    /// `narinfo-cache-positive-ttl` (default 30 days).
    pub narinfo_cache_positive_ttl: u32,
    /// `narinfo-cache-meta-ttl` (default 7 days).
    pub narinfo_cache_meta_ttl: u32,
    /// `keep-build-log` (default `true`).
    pub keep_build_log: bool,
    /// `compress-build-log` (default `true`).
    pub compress_build_log: bool,
    /// `max-build-log-size` in bytes (default 0: no limit).
    pub max_build_log_size: u64,
    /// `log-lines` (default 25).
    pub log_lines: u64,
    /// `external-builders` (default `[]`): the JSON list of helper
    /// programs that build derivations of the systems they name
    /// ([`crate::external`]). Used only with the `external-builders`
    /// experimental feature. Daemon-wide (through the daemon, upstream's
    /// clients do not pass it on either).
    pub external_builders: Vec<crate::external::ExternalBuilder>,
    /// `cas-retention-period` (ekabuild; default 14 days): CAS objects of a
    /// path deleted less than this long ago are kept, so that the next
    /// update or transfer can reuse them. A number of seconds, or with an
    /// `s`, `m`, `h`, `d` or `w` suffix; 0 keeps nothing.
    pub cas_retention_period: u64,
    /// `cas-retention-max-size` (ekabuild; default 4G): at most this many
    /// bytes of pack records are kept for deleted paths, newest deletions
    /// first. `K`/`M`/`G`/`T` suffixes as for `min-free`.
    pub cas_retention_max_size: u64,
    /// `gc-trash` (ekabuild; default `true`, Decision 42 (j)): a deleting
    /// GC renames dead paths into `<ekabuild state>/gc-trash` (same file
    /// system as the store dir, else in place) and unlinks them in the
    /// background after `gc.lock` is released. Output, `bytesFreed` and
    /// the deleted set are unchanged. Daemon-wide.
    pub gc_trash: bool,
    /// `gc-mark` (ekabuild; default `auto`, Decision 42 (j)): how a
    /// whole-store GC computes liveness. `walk`: upstream's per-candidate
    /// walk, a store query per question; `memory`: a snapshot of the whole
    /// graph and a one-pass mark (the same answers, concern 13); `auto`:
    /// `memory` once the store dir has 64 entries. Daemon-wide.
    pub gc_mark: String,
    /// `gc-retention-period` (ekabuild; default 0: off, Decision 42 (j)):
    /// a whole-store GC keeps dead paths last used (registered, or
    /// temp-rooted by a client) less than this long ago. Suffixes as for
    /// `cas-retention-period`. Daemon-wide.
    pub gc_retention_period: u64,
    /// `gc-retention-max-size` (ekabuild; default 0: no cap): of the dead
    /// paths `gc-retention-period` keeps (every dead path when it is 0),
    /// at most this many NAR bytes, most recently used first (an LRU).
    /// Suffixes as for `min-free`. Daemon-wide.
    pub gc_retention_max_size: u64,
    /// `gc-retention-unsubstitutable` (ekabuild; default `false`): a
    /// whole-store GC deletes only dead paths a configured substituter or
    /// the cold tier can give back, and keeps the rest. Daemon-wide.
    pub gc_retention_unsubstitutable: bool,
    /// `cas-compaction-dead-percent` (ekabuild; default 50): a pack is
    /// rewritten once at least this percentage of it is reclaimable (1–100).
    pub cas_compaction_dead_percent: u8,
    /// `cas-compact-on-gc` (ekabuild; default `true`): a deleting
    /// `CollectGarbage` then compacts the CAS in the background, after its
    /// reply: always after `DeleteDead`, after `DeleteSpecific` once the
    /// NAR bytes deleted since the last run reach
    /// `cas-compaction-dead-percent` of the pack bytes.
    pub cas_compact_on_gc: bool,
    /// `cas-substitution` (ekabuild; default `true`): substitute from
    /// ekacas caches (`CASLayout: v1`) object by object; without it every
    /// cache is used through narinfos and NARs. A trusted client may turn
    /// it off for its session.
    pub cas_substitution: bool,
    /// `cas-cold-tier` (ekabuild; default `true`, D12): a garbage
    /// collection **by liveness** keeps the metadata of the valid paths it
    /// deletes while their CAS objects are retained, and clients with
    /// `substitute = true` get them back with no download, before any
    /// cache. `nix-store --delete` never feeds it. A trusted client may
    /// turn it off for its session (also for the GC it runs).
    pub cas_cold_tier: bool,
    /// `cas-prefer-chunked` (ekabuild; default `true`, D10): a lower-priority
    /// CAS cache serves a path when its trusted statement has the same
    /// narHash as the stock cache that would win. Daemon-wide.
    pub cas_prefer_chunked: bool,
    /// `cas-fetch-connections` (ekabuild; default 32, at least 1): range
    /// requests for CAS objects in flight daemon-wide. Daemon-wide.
    pub cas_fetch_connections: u32,
    /// `cas-min-free` (ekabuild; default 1G): below this many free bytes in
    /// the store dir or the state dir, paths are substituted as streamed
    /// NARs instead of object by object. Suffixes as for `min-free`.
    /// Daemon-wide.
    pub cas_min_free: u64,
    /// `cas-pending-expiry` (ekabuild; default 1h): CAS objects written but
    /// never committed (an aborted push, a failed substitution or build
    /// output check) stop being pending after this long, unless an ingest
    /// that started before their last use is still running; their pack
    /// bytes are then reclaimed by the next compaction. A number of
    /// seconds, or with an `s`, `m`, `h`, `d` or `w` suffix; 0 never
    /// expires them. Daemon-wide.
    pub cas_pending_expiry: u64,
    /// `cas-serve-listen` (ekabuild; default empty: off): `HOST:PORT` on
    /// which ekabuildd serves its store as an ekacas cache v1 over HTTP
    /// (narinfos, manifests, packs by range, NARs), so that other machines
    /// can use it as a substituter (`docs/m4-design.md` §5.5). Anyone who
    /// can connect can read every valid path. Daemon-wide.
    pub cas_serve_listen: String,
    /// `grpc-listen` (ekabuild; default empty: off): where ekabuildd serves
    /// nix-grpc-store's `NixRemote` gRPC service (`docs/m7-design.md` §7
    /// item 4). `unix:PATH` (or an absolute path): a Unix socket whose
    /// clients are trusted exactly as on the daemon socket (`allowed-users`,
    /// `trusted-users`); `HOST:PORT`: plaintext TCP on a loopback address
    /// only, every client untrusted. Daemon-wide.
    pub grpc_listen: String,
    /// `cas-serve-secret-key-file` (ekabuild; default empty): a secret key
    /// (as `secret-key-files`) with which the endpoint signs narinfos and
    /// manifests on serve (`Sig` and `CASSig`). Daemon-wide.
    pub cas_serve_secret_key_file: String,
    /// `cas-serve-push-token-file` (ekabuild; default empty: no push): a
    /// file holding the `Bearer` token that `ekabuild push` must present to
    /// the endpoint's push routes (`cas/v1/push/*`). Daemon-wide.
    pub cas_serve_push_token_file: String,
    /// `cas-serve-delta-max-size` (ekabuild; default 0: no cap): at most
    /// this many bytes of delta packs pushed to the endpoint
    /// (`push/delta-pack`) are kept in `<state>/delta-packs`; past it, the
    /// least recently served packs are removed after each push and each
    /// CAS compaction. Packs whose bases or targets the CAS no longer keeps
    /// go with compaction regardless (concern 199). Daemon-wide.
    pub cas_serve_delta_max_size: u64,
    /// `builder-trust` (ekabuild; default empty): `machine=class …`, the
    /// trust class of build machines (`trusted`, `trusted-unsigned`,
    /// `verified`, `untrusted`); unnamed machines are `trusted`. A machine
    /// is named by its store URI or host ([`crate::machines::BuilderPolicy`]).
    /// Daemon-wide.
    pub builder_trust: Vec<(String, crate::machines::MachineTrust)>,
    /// `builder-keys` (ekabuild; default empty): `machine=name:base64 …`,
    /// the keys whose signatures a machine's input-addressed outputs need;
    /// without any for a machine, `trusted-public-keys` (Decision 33).
    /// Daemon-wide.
    pub builder_keys: Vec<(String, String)>,
    /// `keep-intermediates` and the `remote-*` settings (ekabuild).
    pub remote: RemoteBuildSettings,
    /// The `peer-*` settings (ekabuild, M6).
    pub peer: PeerSettings,
    /// The `dialin*` settings (ekabuild, dial-in builders).
    pub dialin: DialinSettings,
    /// The `build-uid-broker` settings (ekabuild, M7a).
    pub build_uids: BuildUidSettings,
    /// Other known settings, by canonical name, as written.
    pub other: BTreeMap<String, String>,
}

impl Default for DaemonSettings {
    /// Defaults for a daemon **not** running as root (Decision 23).
    fn default() -> Self {
        Self::new(false, std::path::Path::new(crate::paths::DEFAULT_CONF_DIR))
    }
}

impl DaemonSettings {
    /// Upstream defaults. `is_root` selects the `build-users-group` default
    /// (`nixbld` for root); `conf_dir` gives the `builders` default.
    pub fn new(is_root: bool, conf_dir: &std::path::Path) -> Self {
        Self {
            trusted_users: vec!["root".into()],
            allowed_users: vec!["*".into()],
            require_sigs: true,
            trusted_public_keys: vec![
                "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=".into(),
            ],
            secret_key_files: Vec::new(),
            max_jobs: 1,
            cores: 0,
            max_substitution_jobs: 16,
            sandbox: SandboxMode::Enabled,
            build_users_group: if is_root {
                "nixbld".into()
            } else {
                String::new()
            },
            max_silent_time: 0,
            timeout: 0,
            build_poll_interval: 5,
            keep_failed: false,
            fsync_store_paths: false,
            sync_before_registering: false,
            keep_going: false,
            fallback: false,
            substitute: true,
            substituters: vec!["https://cache.nixos.org/".into()],
            trusted_substituters: Vec::new(),
            builders: format!("@{}", conf_dir.join("machines").display()),
            post_build_hook: String::new(),
            connect_timeout: 15,
            keep_outputs: false,
            keep_derivations: true,
            min_free: 0,
            max_free: i64::MAX as u64,
            min_free_check_interval: 5,
            narinfo_cache_negative_ttl: 3600,
            narinfo_cache_positive_ttl: 30 * 24 * 3600,
            narinfo_cache_meta_ttl: 7 * 24 * 3600,
            keep_build_log: true,
            compress_build_log: true,
            max_build_log_size: 0,
            log_lines: 25,
            external_builders: Vec::new(),
            cas_retention_period: 14 * 24 * 3600,
            cas_retention_max_size: 4 << 30,
            gc_trash: true,
            gc_mark: "auto".to_owned(),
            gc_retention_period: 0,
            gc_retention_max_size: 0,
            gc_retention_unsubstitutable: false,
            cas_compaction_dead_percent: 50,
            cas_compact_on_gc: true,
            cas_substitution: true,
            cas_cold_tier: true,
            cas_prefer_chunked: true,
            cas_fetch_connections: 32,
            cas_min_free: 1 << 30,
            cas_pending_expiry: 3600,
            cas_serve_listen: String::new(),
            grpc_listen: String::new(),
            cas_serve_secret_key_file: String::new(),
            cas_serve_push_token_file: String::new(),
            cas_serve_delta_max_size: 0,
            builder_trust: Vec::new(),
            builder_keys: Vec::new(),
            remote: RemoteBuildSettings::default(),
            peer: PeerSettings::default(),
            dialin: DialinSettings::default(),
            build_uids: BuildUidSettings::default(),
            other: default_sandbox_shell()
                .map(|sh| ("sandbox-paths".to_owned(), format!("/bin/sh={sh}")))
                .into_iter()
                .collect(),
        }
    }

    /// The settings as upstream's `globalConfig.toKeyValue()`
    /// (`nix:src/libutil/configuration.cc`), one `name = value` line each,
    /// sorted by name: the `NIX_CONFIG` a post-build hook gets
    /// (`nix:src/libstore/build/derivation-building-goal.cc`,
    /// `runPostBuildHook`). Upstream lists every registered setting; this
    /// lists the typed upstream settings (defaults included) and every
    /// other upstream setting that was set. Settings that are ekabuild's
    /// own ([`is_ekabuild_only`]) are left out, so a C++ `nix` in the hook
    /// does not warn about unknown settings.
    pub fn to_key_value(&self) -> String {
        let mut m: BTreeMap<&str, String> = self
            .other
            .iter()
            .filter(|(k, _)| !is_ekabuild_only(k))
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect();
        let list = |v: &[String]| v.join(" ");
        let b = |v: bool| if v { "true" } else { "false" }.to_owned();
        for (k, v) in [
            ("trusted-users", list(&self.trusted_users)),
            ("allowed-users", list(&self.allowed_users)),
            ("require-sigs", b(self.require_sigs)),
            ("trusted-public-keys", list(&self.trusted_public_keys)),
            ("secret-key-files", list(&self.secret_key_files)),
            ("max-jobs", self.max_jobs.to_string()),
            ("cores", self.cores.to_string()),
            (
                "max-substitution-jobs",
                self.max_substitution_jobs.to_string(),
            ),
            ("sandbox", self.sandbox.as_str().to_owned()),
            ("build-users-group", self.build_users_group.clone()),
            ("max-silent-time", self.max_silent_time.to_string()),
            ("timeout", self.timeout.to_string()),
            ("build-poll-interval", self.build_poll_interval.to_string()),
            ("keep-failed", b(self.keep_failed)),
            ("fsync-store-paths", b(self.fsync_store_paths)),
            ("sync-before-registering", b(self.sync_before_registering)),
            ("keep-going", b(self.keep_going)),
            ("fallback", b(self.fallback)),
            ("substitute", b(self.substitute)),
            ("substituters", list(&self.substituters)),
            ("trusted-substituters", list(&self.trusted_substituters)),
            ("builders", self.builders.clone()),
            ("post-build-hook", self.post_build_hook.clone()),
            ("connect-timeout", self.connect_timeout.to_string()),
            ("keep-outputs", b(self.keep_outputs)),
            ("keep-derivations", b(self.keep_derivations)),
            ("min-free", self.min_free.to_string()),
            ("max-free", self.max_free.to_string()),
            (
                "min-free-check-interval",
                self.min_free_check_interval.to_string(),
            ),
            (
                "narinfo-cache-negative-ttl",
                self.narinfo_cache_negative_ttl.to_string(),
            ),
            (
                "narinfo-cache-positive-ttl",
                self.narinfo_cache_positive_ttl.to_string(),
            ),
            (
                "narinfo-cache-meta-ttl",
                self.narinfo_cache_meta_ttl.to_string(),
            ),
            ("keep-build-log", b(self.keep_build_log)),
            ("compress-build-log", b(self.compress_build_log)),
            ("max-build-log-size", self.max_build_log_size.to_string()),
            ("log-lines", self.log_lines.to_string()),
            (
                "external-builders",
                crate::external::render_external_builders(&self.external_builders),
            ),
        ] {
            m.insert(k, v);
        }
        m.into_iter().map(|(k, v)| format!("{k} = {v}\n")).collect()
    }

    /// The per-machine policy of `builder-trust` and `builder-keys`.
    pub fn builder_policy(&self) -> crate::machines::BuilderPolicy {
        crate::machines::BuilderPolicy {
            trust: self.builder_trust.clone(),
            keys: self.builder_keys.clone(),
        }
    }

    /// Set a setting by name as upstream `Config::set`: aliases and
    /// `extra-<name>` (append) are accepted. Returns `Ok(None)` for an
    /// unknown name, else the resolved setting.
    pub fn set(
        &mut self,
        name: &str,
        value: &str,
    ) -> Result<Option<&'static SettingInfo>, ValueError> {
        let Some((info, append)) = resolve(name) else {
            return Ok(None);
        };
        self.set_resolved(info, value, append)?;
        Ok(Some(info))
    }

    /// Set an already resolved setting.
    pub(crate) fn set_resolved(
        &mut self,
        info: &SettingInfo,
        value: &str,
        append: bool,
    ) -> Result<(), ValueError> {
        let n = info.name;
        let b = |v: &str| parse_bool(n, v);
        let set_list = |field: &mut Vec<String>, dedup: bool| {
            if !append {
                field.clear();
            }
            for t in tokens(value) {
                if !(dedup && field.iter().any(|x| x == t)) {
                    field.push(t.to_owned());
                }
            }
        };
        match n {
            "trusted-users" => set_list(&mut self.trusted_users, false),
            "allowed-users" => set_list(&mut self.allowed_users, false),
            "require-sigs" => self.require_sigs = b(value)?,
            "trusted-public-keys" => set_list(&mut self.trusted_public_keys, false),
            "secret-key-files" => set_list(&mut self.secret_key_files, false),
            "max-jobs" => self.max_jobs = parse_max_jobs(n, value)?,
            "cores" => self.cores = parse_int(n, value)?,
            "max-substitution-jobs" => self.max_substitution_jobs = parse_int(n, value)?,
            "sandbox" => self.sandbox = parse_sandbox(n, value)?,
            "build-users-group" => self.build_users_group = value.to_owned(),
            "max-silent-time" => self.max_silent_time = parse_int(n, value)?,
            "timeout" => self.timeout = parse_int(n, value)?,
            "build-poll-interval" => self.build_poll_interval = parse_int(n, value)?,
            "keep-failed" => self.keep_failed = b(value)?,
            "fsync-store-paths" => self.fsync_store_paths = b(value)?,
            "sync-before-registering" => self.sync_before_registering = b(value)?,
            "keep-going" => self.keep_going = b(value)?,
            "fallback" => self.fallback = b(value)?,
            "substitute" => self.substitute = b(value)?,
            "substituters" => set_list(&mut self.substituters, false),
            "trusted-substituters" => set_list(&mut self.trusted_substituters, true),
            "builders" => self.builders = value.to_owned(),
            "post-build-hook" => self.post_build_hook = value.to_owned(),
            "connect-timeout" => self.connect_timeout = parse_int(n, value)?,
            "keep-outputs" => self.keep_outputs = b(value)?,
            "keep-derivations" => self.keep_derivations = b(value)?,
            "min-free" => self.min_free = parse_int(n, value)?,
            "max-free" => self.max_free = parse_int(n, value)?,
            "min-free-check-interval" => self.min_free_check_interval = parse_int(n, value)?,
            "narinfo-cache-negative-ttl" => self.narinfo_cache_negative_ttl = parse_int(n, value)?,
            "narinfo-cache-positive-ttl" => self.narinfo_cache_positive_ttl = parse_int(n, value)?,
            "narinfo-cache-meta-ttl" => self.narinfo_cache_meta_ttl = parse_int(n, value)?,
            "keep-build-log" => self.keep_build_log = b(value)?,
            "compress-build-log" => self.compress_build_log = b(value)?,
            "max-build-log-size" => self.max_build_log_size = parse_int(n, value)?,
            "log-lines" => self.log_lines = parse_int(n, value)?,
            "external-builders" => {
                self.external_builders = crate::external::parse_external_builders(value)
                    .map_err(|e| ValueError::Parse(n.to_owned(), e))?;
            }
            "cas-retention-period" => self.cas_retention_period = parse_duration(n, value)?,
            "cas-retention-max-size" => self.cas_retention_max_size = parse_int(n, value)?,
            "gc-trash" => self.gc_trash = b(value)?,
            "gc-retention-period" => self.gc_retention_period = parse_duration(n, value)?,
            "gc-retention-max-size" => self.gc_retention_max_size = parse_int(n, value)?,
            "gc-retention-unsubstitutable" => self.gc_retention_unsubstitutable = b(value)?,
            "gc-mark" => {
                let v = value.trim();
                if !matches!(v, "auto" | "walk" | "memory") {
                    return Err(ValueError::Invalid(
                        n.to_owned(),
                        v.to_owned(),
                        "expected 'auto', 'walk' or 'memory'".to_owned(),
                    ));
                }
                self.gc_mark = v.to_owned();
            }
            "cas-compaction-dead-percent" => {
                self.cas_compaction_dead_percent = parse_int(n, value)
                    .ok()
                    .filter(|p: &u8| (1..=100).contains(p))
                    .ok_or_else(|| ValueError::Int(n.to_owned(), value.to_owned()))?;
            }
            "cas-compact-on-gc" => self.cas_compact_on_gc = b(value)?,
            "cas-substitution" => self.cas_substitution = b(value)?,
            "cas-cold-tier" => self.cas_cold_tier = b(value)?,
            "cas-prefer-chunked" => self.cas_prefer_chunked = b(value)?,
            "cas-fetch-connections" => {
                self.cas_fetch_connections = parse_int(n, value)
                    .ok()
                    .filter(|c: &u32| *c >= 1)
                    .ok_or_else(|| ValueError::Int(n.to_owned(), value.to_owned()))?;
            }
            "cas-min-free" => self.cas_min_free = parse_int(n, value)?,
            "cas-pending-expiry" => self.cas_pending_expiry = parse_duration(n, value)?,
            "cas-serve-listen" => self.cas_serve_listen = value.trim().to_owned(),
            "grpc-listen" => self.grpc_listen = value.trim().to_owned(),
            "cas-serve-secret-key-file" => self.cas_serve_secret_key_file = value.trim().to_owned(),
            "cas-serve-push-token-file" => self.cas_serve_push_token_file = value.trim().to_owned(),
            "cas-serve-delta-max-size" => self.cas_serve_delta_max_size = parse_int(n, value)?,
            "builder-trust" => {
                let v = crate::machines::parse_builder_trust(value)
                    .map_err(|e| ValueError::Invalid(n.to_owned(), value.to_owned(), e))?;
                if !append {
                    self.builder_trust.clear();
                }
                self.builder_trust.extend(v);
            }
            "builder-keys" => {
                let v = crate::machines::parse_builder_keys(value)
                    .map_err(|e| ValueError::Invalid(n.to_owned(), value.to_owned(), e))?;
                if !append {
                    self.builder_keys.clear();
                }
                self.builder_keys.extend(v);
            }
            "keep-intermediates" => {
                self.remote.keep_intermediates = match value.trim() {
                    "none" => KeepIntermediates::None,
                    "small" => KeepIntermediates::Small,
                    "all" => KeepIntermediates::All,
                    _ => {
                        return Err(ValueError::Invalid(
                            n.to_owned(),
                            value.to_owned(),
                            "expected 'none', 'small' or 'all'".to_owned(),
                        ));
                    }
                }
            }
            "keep-intermediates-max-size" => {
                self.remote.keep_intermediates_max_size = parse_int(n, value)?;
            }
            "remote-upload-secret-key-file" => {
                self.remote.upload_secret_key_file = value.trim().to_owned();
            }
            "remote-inventory-ttl" => self.remote.inventory_ttl = parse_duration(n, value)?,
            "remote-max-delay" => self.remote.max_delay = parse_duration(n, value)?,
            "remote-transfer-connections" => {
                self.remote.transfer_connections = parse_int(n, value)
                    .ok()
                    .filter(|c: &u32| *c >= 1)
                    .ok_or_else(|| ValueError::Int(n.to_owned(), value.to_owned()))?;
            }
            "remote-upload-bandwidth" => self.remote.upload_bandwidth = parse_int(n, value)?,
            "remote-pin-rotate" => {
                self.remote.pin_rotate = parse_duration(n, value)
                    .ok()
                    .filter(|d| *d >= 1)
                    .ok_or_else(|| ValueError::Int(n.to_owned(), value.to_owned()))?;
            }
            "remote-pin-lease" => self.remote.pin_lease = parse_duration(n, value)?,
            "remote-transient-retries" => self.remote.transient_retries = parse_int(n, value)?,
            "remote-quarantine" => self.remote.quarantine = parse_duration(n, value)?,
            "remote-trusted-only" => {
                if !append {
                    self.remote.trusted_only.clear();
                }
                self.remote
                    .trusted_only
                    .extend(tokens(value).map(str::to_owned));
            }
            "remote-orchestrator-max-slots" => {
                self.remote.orchestrator_max_slots = parse_int(n, value)?;
            }
            "remote-idle-timeout" => self.remote.idle_timeout = parse_duration(n, value)?,
            "remote-query-missing-threshold" => {
                self.remote.query_missing_threshold = parse_int(n, value)?;
            }
            "remote-defer-substitution" => self.remote.defer_substitution = b(value)?,
            "remote-chunk-affinity" => self.remote.chunk_affinity = b(value)?,
            "placement-estimates" => {
                self.remote.placement_estimates = match value.trim() {
                    "off" => false,
                    "history" => true,
                    _ => {
                        return Err(ValueError::Invalid(
                            n.to_owned(),
                            value.to_owned(),
                            "expected 'off' or 'history'".to_owned(),
                        ));
                    }
                };
            }
            "speculative" => {
                self.remote.speculative = match value.trim() {
                    "off" => Speculative::Off,
                    "stragglers" => Speculative::Stragglers,
                    "critical-path" => Speculative::CriticalPath,
                    _ => {
                        return Err(ValueError::Invalid(
                            n.to_owned(),
                            value.to_owned(),
                            "expected 'off', 'stragglers' or 'critical-path'".to_owned(),
                        ));
                    }
                };
            }
            "speculative-max-share" => {
                self.remote.speculative_max_share = value
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|f| (0.0..=1.0).contains(f))
                    .map(|f| (f * 1000.0).round() as u32)
                    .ok_or_else(|| {
                        ValueError::Invalid(
                            n.to_owned(),
                            value.to_owned(),
                            "expected a fraction between 0 and 1".to_owned(),
                        )
                    })?;
            }
            "speculative-critical-slowdown" => {
                self.remote.speculative_critical_slowdown = value
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|f| *f > 0.0 && *f <= 100.0)
                    .map(|f| (f * 1000.0).round() as u32)
                    .filter(|t| *t > 0)
                    .ok_or_else(|| {
                        ValueError::Invalid(
                            n.to_owned(),
                            value.to_owned(),
                            "expected a positive factor of at most 100".to_owned(),
                        )
                    })?;
            }
            "remote-reconnect-cost" => self.remote.reconnect_cost = parse_duration(n, value)?,
            "peer-listen" => {
                self.peer.listen = parse_peer_listen(value)
                    .map_err(|e| ValueError::Invalid(n.to_owned(), value.to_owned(), e))?;
            }
            "peer-relays" => {
                self.peer.relays = parse_peer_relays(value)
                    .map_err(|e| ValueError::Invalid(n.to_owned(), value.to_owned(), e))?;
            }
            "peer-allow" => {
                let v = parse_peer_allow(value)
                    .map_err(|e| ValueError::Invalid(n.to_owned(), value.to_owned(), e))?;
                if !append {
                    self.peer.allow.clear();
                }
                self.peer.allow.extend(v);
            }
            "peer-max-streams" => {
                self.peer.max_streams = parse_int(n, value)
                    .ok()
                    .filter(|c: &u32| *c >= 1)
                    .ok_or_else(|| ValueError::Int(n.to_owned(), value.to_owned()))?;
            }
            "peer-pending-quota" => self.peer.pending_quota = parse_int(n, value)?,
            "peer-bandwidth" => self.peer.bandwidth = parse_int(n, value)?,
            "peer-max-ops" => self.peer.max_ops_per_minute = parse_int(n, value)?,
            "peer-handshake-rate" => self.peer.handshake_rate = parse_int(n, value)?,
            "peer-handshake-burst" => {
                self.peer.handshake_burst = parse_int(n, value)
                    .ok()
                    .filter(|c: &u32| *c >= 1)
                    .ok_or_else(|| ValueError::Int(n.to_owned(), value.to_owned()))?;
            }
            "peer-reservations" => {
                self.peer.reservations = match value.trim() {
                    "off" | "false" => false,
                    "on" | "true" => true,
                    _ => {
                        return Err(ValueError::Invalid(
                            n.to_owned(),
                            value.to_owned(),
                            "expected 'off' or 'on'".to_owned(),
                        ));
                    }
                };
            }
            "peer-share" => {
                let v = parse_peer_share(value)
                    .map_err(|e| ValueError::Invalid(n.to_owned(), value.to_owned(), e))?;
                if !append {
                    self.peer.share.clear();
                }
                self.peer.share.extend(v);
            }
            "peer-reserve-ttl" => {
                self.peer.reserve_ttl = parse_duration(n, value)
                    .ok()
                    .filter(|d| *d >= 1)
                    .ok_or_else(|| ValueError::Int(n.to_owned(), value.to_owned()))?;
            }
            "local-reserved-slots" => self.peer.local_reserved_slots = parse_int(n, value)?,
            "dialin" => self.dialin.enable = b(value)?,
            "dialin-heartbeat" => {
                self.dialin.heartbeat = parse_duration(n, value)
                    .ok()
                    .filter(|d| *d >= 1)
                    .ok_or_else(|| ValueError::Int(n.to_owned(), value.to_owned()))?;
            }
            "dialin-heartbeat-misses" => {
                self.dialin.heartbeat_misses =
                    parse_int(n, value)
                        .ok()
                        .filter(|c: &u32| *c >= 1)
                        .ok_or_else(|| ValueError::Int(n.to_owned(), value.to_owned()))?;
            }
            "dialin-token-file" => self.dialin.token_file = value.trim().to_owned(),
            "dialin-max-jobs" => self.dialin.max_jobs = parse_int(n, value)?,
            "dialin-speed-factor" => {
                self.dialin.speed_factor_milli = value
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite() && *f > 0.0 && *f < 1e6)
                    .map(|f| (f * 1000.0).round() as u32)
                    .filter(|m| *m >= 1)
                    .ok_or_else(|| {
                        ValueError::Invalid(
                            n.to_owned(),
                            value.to_owned(),
                            "expected a positive number".to_owned(),
                        )
                    })?;
            }
            "dialin-drain-timeout" => self.dialin.drain_timeout = parse_duration(n, value)?,
            "build-uid-broker" => {
                self.build_uids.broker = match value.trim() {
                    "single" => UidBrokerKind::Single,
                    "subuid" => UidBrokerKind::Subuid,
                    _ => {
                        return Err(ValueError::Invalid(
                            n.to_owned(),
                            value.to_owned(),
                            "expected 'single' or 'subuid'".to_owned(),
                        ));
                    }
                }
            }
            "build-subuid-range" => self.build_uids.subuid_range = parse_id_range(n, value)?,
            "build-subgid-range" => self.build_uids.subgid_range = parse_id_range(n, value)?,
            "build-subuid-slots" => self.build_uids.slots = parse_int(n, value)?,
            "build-userns-socket" => self.build_uids.userns_socket = value.trim().to_owned(),
            "build-userns-spawn" => self.build_uids.userns_spawn = b(value)?,
            "build-userns-hold" => self.build_uids.userns_hold = Some(parse_int(n, value)?),
            _ => {
                let joined = tokens(value).collect::<Vec<_>>().join(" ");
                // `extra-system-features`/`extra-extra-platforms` append to
                // the host default, as upstream's (unset) default value.
                if append
                    && !self.other.contains_key(n)
                    && let Some(d) = crate::host::default_list(n)
                {
                    self.other
                        .insert(n.to_owned(), d.into_iter().collect::<Vec<_>>().join(" "));
                }
                let entry = self.other.entry(n.to_owned()).or_default();
                if append && !entry.is_empty() {
                    if !joined.is_empty() {
                        entry.push(' ');
                        entry.push_str(&joined);
                    }
                } else {
                    *entry = joined;
                }
            }
        }
        Ok(())
    }
}

fn tokens(s: &str) -> impl Iterator<Item = &str> {
    s.split([' ', '\t', '\n', '\r']).filter(|t| !t.is_empty())
}

/// `BaseSetting<bool>::parse`: `true`/`yes`/`1` and `false`/`no`/`0`.
pub fn parse_bool(name: &str, v: &str) -> Result<bool, ValueError> {
    match v {
        "true" | "yes" | "1" => Ok(true),
        "false" | "no" | "0" => Ok(false),
        _ => Err(ValueError::Bool(name.to_owned(), v.to_owned())),
    }
}

fn parse_sandbox(name: &str, v: &str) -> Result<SandboxMode, ValueError> {
    match v {
        "true" => Ok(SandboxMode::Enabled),
        "relaxed" => Ok(SandboxMode::Relaxed),
        "false" => Ok(SandboxMode::Disabled),
        _ => Err(ValueError::Sandbox(name.to_owned(), v.to_owned())),
    }
}

/// `MaxBuildJobsSetting::parse`: `auto` (CPU count, at least 1) or a plain
/// integer; unlike other integer settings, no unit suffix.
pub fn parse_max_jobs(name: &str, v: &str) -> Result<u32, ValueError> {
    if v == "auto" {
        let n = std::thread::available_parallelism().map_or(1, |n| n.get());
        return Ok(u32::try_from(n).unwrap_or(u32::MAX).max(1));
    }
    string2int::<u32>(v).ok_or_else(|| ValueError::MaxJobs(name.to_owned()))
}

/// Upstream `string2Int`: optional `-` (signed types only) and decimal
/// digits, nothing else.
fn string2int<N: TryFrom<i128>>(s: &str) -> Option<N> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let v: i128 = s.parse().ok()?;
    N::try_from(v).ok()
}

/// A duration in seconds (ekabuild's own settings): decimal digits with an
/// optional `s`, `m`, `h`, `d` or `w` suffix.
pub fn parse_duration(name: &str, v: &str) -> Result<u64, ValueError> {
    let err = || ValueError::Int(name.to_owned(), v.to_owned());
    let (num, mult): (&str, u64) = match v.as_bytes().last() {
        Some(b's') => (&v[..v.len() - 1], 1),
        Some(b'm') => (&v[..v.len() - 1], 60),
        Some(b'h') => (&v[..v.len() - 1], 3600),
        Some(b'd') => (&v[..v.len() - 1], 24 * 3600),
        Some(b'w') => (&v[..v.len() - 1], 7 * 24 * 3600),
        _ => (v, 1),
    };
    let n: u64 = string2int(num).ok_or_else(err)?;
    n.checked_mul(mult).ok_or_else(err)
}

/// Integer settings (`string2IntWithUnitPrefix`): an optional
/// case-insensitive `K`, `M`, `G` or `T` suffix multiplies by a power of
/// 1024. Overflow is an error (upstream silently wraps).
pub fn parse_int<N: TryFrom<i128>>(name: &str, v: &str) -> Result<N, ValueError> {
    let err = || ValueError::Int(name.to_owned(), v.to_owned());
    let (num, mult): (&str, i128) = match v.as_bytes().last().map(u8::to_ascii_uppercase) {
        Some(b'K') => (&v[..v.len() - 1], 1 << 10),
        Some(b'M') => (&v[..v.len() - 1], 1 << 20),
        Some(b'G') => (&v[..v.len() - 1], 1 << 30),
        Some(b'T') => (&v[..v.len() - 1], 1 << 40),
        Some(c) if c.is_ascii_alphabetic() => return Err(err()),
        _ => (v, 1),
    };
    let n: i128 = string2int(num).ok_or_else(err)?;
    let signed_ok = N::try_from(-1).is_ok();
    if n < 0 && !signed_ok {
        return Err(err());
    }
    n.checked_mul(mult)
        .and_then(|x| N::try_from(x).ok())
        .ok_or_else(err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let d = DaemonSettings::default();
        assert_eq!(d.trusted_users, ["root"]);
        assert_eq!(d.allowed_users, ["*"]);
        assert_eq!(d.max_jobs, 1);
        assert_eq!(d.build_users_group, "");
        assert_eq!(d.builders, "@/etc/nix/machines");
        assert_eq!(d.max_free, 9223372036854775807);
        let r = DaemonSettings::new(true, std::path::Path::new("/t/etc"));
        assert_eq!(r.build_users_group, "nixbld");
        assert_eq!(r.builders, "@/t/etc/machines");
    }

    #[test]
    fn to_key_value_lists_upstream_settings_only() {
        let mut d = DaemonSettings::default();
        d.set("netrc-file", "/run/credentials/netrc").unwrap();
        d.set("fod-network", "host").unwrap();
        d.set("cas-min-free", "1").unwrap();
        d.set("secret-key-files", "/a /b").unwrap();
        d.set("sandbox", "relaxed").unwrap();
        let kv = d.to_key_value();
        let lines: Vec<&str> = kv.lines().collect();
        assert!(
            lines.contains(&"netrc-file = /run/credentials/netrc"),
            "{kv}"
        );
        assert!(lines.contains(&"secret-key-files = /a /b"), "{kv}");
        assert!(lines.contains(&"sandbox = relaxed"), "{kv}");
        assert!(lines.contains(&"require-sigs = true"), "{kv}");
        assert!(lines.contains(&"max-free = 9223372036854775807"), "{kv}");
        assert!(!kv.contains("fod-network") && !kv.contains("cas-"), "{kv}");
        let mut sorted = lines.clone();
        sorted.sort_unstable();
        assert_eq!(lines, sorted);
        for l in &lines {
            let name = l.split(" = ").next().unwrap();
            assert!(lookup(name).is_some(), "{name}");
        }
    }

    // Mirrors nix:src/libutil-tests/config.cc setUndefinedSetting,
    // setDefinedSetting, setSettingAlias.
    #[test]
    fn set_and_aliases() {
        let mut d = DaemonSettings::default();
        assert!(d.set("undefined-key", "value").unwrap().is_none());
        assert!(d.set("build-max-jobs", "4").unwrap().is_some());
        assert_eq!(d.max_jobs, 4);
        d.set("max-jobs", "2").unwrap();
        assert_eq!(d.max_jobs, 2);
        d.set("gc-keep-outputs", "yes").unwrap();
        assert!(d.keep_outputs);
        d.set("build-use-sandbox", "relaxed").unwrap();
        assert_eq!(d.sandbox, SandboxMode::Relaxed);
        d.set("binary-caches", "a b").unwrap();
        assert_eq!(d.substituters, ["a", "b"]);
    }

    // Mirrors addSetting: `extra-` only for appendable settings.
    #[test]
    fn extra_appends() {
        let mut d = DaemonSettings::default();
        d.set("extra-substituters", "https://x").unwrap();
        assert_eq!(d.substituters, ["https://cache.nixos.org/", "https://x"]);
        d.set("extra-binary-caches", "https://y").unwrap();
        assert_eq!(d.substituters.len(), 3);
        d.set("substituters", "z").unwrap();
        assert_eq!(d.substituters, ["z"]);
        d.set("extra-trusted-users", "@wheel alice").unwrap();
        assert_eq!(d.trusted_users, ["root", "@wheel", "alice"]);
        d.set("extra-trusted-substituters", "a a b").unwrap();
        d.set("extra-trusted-substituters", "b c").unwrap();
        assert_eq!(d.trusted_substituters, ["a", "b", "c"]);
        // Not appendable: unknown.
        assert!(d.set("extra-max-jobs", "3").unwrap().is_none());
        // `extra-system-features` appends to the host default.
        d.set("extra-system-features", "gpu").unwrap();
        let f = &d.other["system-features"];
        assert!(f.contains("big-parallel") && f.ends_with(" gpu"), "{f}");
        // `extra-platforms` is itself a setting; `extra-extra-platforms` appends.
        d.set("extra-platforms", "i686-linux").unwrap();
        d.set("extra-extra-platforms", "armv7l-linux").unwrap();
        assert_eq!(d.other["extra-platforms"], "i686-linux armv7l-linux");
    }

    #[test]
    fn setting_flags() {
        let set = |name: &str, value| {
            Some(SettingFlag::Set {
                name: name.to_owned(),
                value,
            })
        };
        let with = |name: &str| {
            Some(SettingFlag::WithValue {
                name: name.to_owned(),
            })
        };
        assert_eq!(setting_flag("--keep-going"), set("keep-going", "true"));
        assert_eq!(setting_flag("--no-substitute"), set("substitute", "false"));
        assert_eq!(setting_flag("--sandbox"), set("sandbox", "true"));
        assert_eq!(setting_flag("--no-sandbox"), set("sandbox", "false"));
        assert_eq!(setting_flag("--relaxed-sandbox"), set("sandbox", "relaxed"));
        assert_eq!(setting_flag("--max-jobs"), with("max-jobs"));
        assert_eq!(setting_flag("--build-max-jobs"), with("max-jobs"));
        assert_eq!(
            setting_flag("--extra-substituters"),
            with("extra-substituters")
        );
        assert_eq!(setting_flag("--extra-platforms"), with("extra-platforms"));
        assert_eq!(
            setting_flag("--extra-extra-platforms"),
            with("extra-extra-platforms")
        );
        assert_eq!(setting_flag("--no-max-jobs"), None);
        assert_eq!(setting_flag("--extra-max-jobs"), None);
        assert_eq!(setting_flag("--frobnicate"), None);
        assert_eq!(setting_flag("keep-going"), None);
        assert_eq!(parse_int_with_unit_prefix("12"), Ok(12));
        assert_eq!(parse_int_with_unit_prefix("2k"), Ok(2048));
        assert_eq!(parse_int_with_unit_prefix("1G"), Ok(1 << 30));
        assert!(parse_int_with_unit_prefix("1x").is_err());
        assert!(parse_int_with_unit_prefix("a").is_err());
    }

    #[test]
    fn values() {
        let mut d = DaemonSettings::default();
        for (v, want) in [
            ("true", true),
            ("yes", true),
            ("1", true),
            ("false", false),
            ("no", false),
            ("0", false),
        ] {
            d.set("require-sigs", v).unwrap();
            assert_eq!(d.require_sigs, want);
        }
        assert_eq!(
            d.set("require-sigs", "on").unwrap_err().to_string(),
            "Boolean setting 'require-sigs' has invalid value 'on'"
        );
        assert!(d.set("sandbox", "yes").is_err());
        d.set("max-jobs", "auto").unwrap();
        assert!(d.max_jobs >= 1);
        d.set("max-jobs", "0").unwrap();
        assert_eq!(d.max_jobs, 0);
        assert_eq!(
            d.set("max-jobs", "4K").unwrap_err().to_string(),
            "configuration setting 'max-jobs' should be 'auto' or an integer"
        );
        d.set("min-free", "1G").unwrap();
        assert_eq!(d.min_free, 1 << 30);
        d.set("max-free", "3k").unwrap();
        assert_eq!(d.max_free, 3072);
        assert_eq!(d.min_free_check_interval, 5);
        d.set("min-free-check-interval", "1").unwrap();
        assert_eq!(d.min_free_check_interval, 1);
        assert!(d.set("min-free-check-interval", "-1").is_err());
        d.set("max-silent-time", "-5").unwrap();
        assert_eq!(d.max_silent_time, -5);
        for bad in ["-1", "1X", "", "+1", " 1", "99999999999999999999999T"] {
            assert!(d.set("min-free", bad).is_err(), "{bad}");
        }
        assert!(d.set("cores", "4294967296").is_err());
        d.set("builders", "").unwrap();
        assert_eq!(d.builders, "");
    }

    /// Decision 42 (j): the GC's own settings and their defaults (policies
    /// off, trash on, `auto` mark), daemon-wide.
    #[test]
    fn gc_settings() {
        let mut d = DaemonSettings::default();
        assert!(d.gc_trash);
        assert_eq!(d.gc_mark, "auto");
        assert_eq!((d.gc_retention_period, d.gc_retention_max_size), (0, 0));
        assert!(!d.gc_retention_unsubstitutable);
        d.set("gc-trash", "false").unwrap();
        d.set("gc-mark", "memory").unwrap();
        assert!(d.set("gc-mark", "fast").is_err());
        d.set("gc-retention-period", "2w").unwrap();
        d.set("gc-retention-max-size", "10G").unwrap();
        d.set("gc-retention-unsubstitutable", "true").unwrap();
        assert!(!d.gc_trash);
        assert_eq!(d.gc_mark, "memory");
        assert_eq!(d.gc_retention_period, 14 * 24 * 3600);
        assert_eq!(d.gc_retention_max_size, 10 << 30);
        assert!(d.gc_retention_unsubstitutable);
        for n in [
            "gc-trash",
            "gc-mark",
            "gc-retention-period",
            "gc-retention-max-size",
            "gc-retention-unsubstitutable",
        ] {
            assert_eq!(lookup(n).unwrap().scope, Scope::Other, "{n}");
        }
    }

    #[test]
    fn cas_settings() {
        let mut d = DaemonSettings::default();
        assert_eq!(d.cas_retention_period, 14 * 24 * 3600);
        assert_eq!(d.cas_retention_max_size, 4 << 30);
        assert_eq!(d.cas_compaction_dead_percent, 50);
        assert!(d.cas_compact_on_gc);
        d.set("cas-retention-period", "3d").unwrap();
        assert_eq!(d.cas_retention_period, 3 * 24 * 3600);
        d.set("cas-retention-period", "90").unwrap();
        assert_eq!(d.cas_retention_period, 90);
        d.set("cas-retention-period", "2w").unwrap();
        assert_eq!(d.cas_retention_period, 14 * 24 * 3600);
        assert!(d.set("cas-retention-period", "1y").is_err());
        assert!(d.set("cas-retention-period", "-1d").is_err());
        d.set("cas-retention-max-size", "512M").unwrap();
        assert_eq!(d.cas_retention_max_size, 512 << 20);
        d.set("cas-compaction-dead-percent", "100").unwrap();
        assert_eq!(d.cas_compaction_dead_percent, 100);
        assert!(d.set("cas-compaction-dead-percent", "0").is_err());
        assert!(d.set("cas-compaction-dead-percent", "101").is_err());
        d.set("cas-compact-on-gc", "false").unwrap();
        assert!(!d.cas_compact_on_gc);
        // Daemon-wide: not a store setting a client could override.
        assert_eq!(lookup("cas-retention-period").unwrap().scope, Scope::Other);
    }

    #[test]
    fn cas_substitution_settings() {
        let mut d = DaemonSettings::default();
        assert!(d.cas_substitution && d.cas_cold_tier && d.cas_prefer_chunked);
        assert_eq!(d.cas_fetch_connections, 32);
        assert_eq!(d.cas_min_free, 1 << 30);
        d.set("cas-substitution", "false").unwrap();
        d.set("cas-cold-tier", "false").unwrap();
        d.set("cas-prefer-chunked", "false").unwrap();
        assert!(!d.cas_substitution && !d.cas_cold_tier && !d.cas_prefer_chunked);
        assert_eq!(
            d.set("cas-cold-tier", "maybe").unwrap_err().to_string(),
            "Boolean setting 'cas-cold-tier' has invalid value 'maybe'"
        );
        d.set("cas-fetch-connections", "8").unwrap();
        assert_eq!(d.cas_fetch_connections, 8);
        assert!(d.set("cas-fetch-connections", "0").is_err());
        assert!(d.set("cas-fetch-connections", "-1").is_err());
        assert!(d.set("cas-fetch-connections", "x").is_err());
        assert_eq!(d.cas_fetch_connections, 8);
        d.set("cas-min-free", "512M").unwrap();
        assert_eq!(d.cas_min_free, 512 << 20);
        d.set("cas-min-free", "0").unwrap();
        assert_eq!(d.cas_min_free, 0);
        assert!(d.set("cas-min-free", "lots").is_err());
        assert_eq!(d.cas_pending_expiry, 3600);
        d.set("cas-pending-expiry", "2d").unwrap();
        assert_eq!(d.cas_pending_expiry, 2 * 24 * 3600);
        d.set("cas-pending-expiry", "0").unwrap();
        assert_eq!(d.cas_pending_expiry, 0);
        assert!(d.set("cas-pending-expiry", "soon").is_err());
        assert!(d.cas_serve_listen.is_empty() && d.cas_serve_push_token_file.is_empty());
        d.set("cas-serve-listen", " 127.0.0.1:8081 ").unwrap();
        d.set("cas-serve-push-token-file", "/etc/ekabuild/push-token")
            .unwrap();
        d.set("cas-serve-secret-key-file", "/etc/nix/cache.sec")
            .unwrap();
        assert_eq!(d.cas_serve_listen, "127.0.0.1:8081");
        assert_eq!(d.cas_serve_push_token_file, "/etc/ekabuild/push-token");
        assert_eq!(d.cas_serve_secret_key_file, "/etc/nix/cache.sec");
        assert_eq!(d.cas_serve_delta_max_size, 0);
        d.set("cas-serve-delta-max-size", "2G").unwrap();
        assert_eq!(d.cas_serve_delta_max_size, 2 << 30);
        assert!(d.set("cas-serve-delta-max-size", "big").is_err());
        // Session-overridable by trusted clients only; the rest daemon-wide.
        for (name, scope) in [
            ("cas-substitution", Scope::Store),
            ("cas-cold-tier", Scope::Store),
            ("cas-prefer-chunked", Scope::Other),
            ("cas-fetch-connections", Scope::Other),
            ("cas-min-free", Scope::Other),
            ("cas-pending-expiry", Scope::Other),
            ("cas-serve-listen", Scope::Other),
            ("cas-serve-secret-key-file", Scope::Other),
            ("cas-serve-push-token-file", Scope::Other),
            ("cas-serve-delta-max-size", Scope::Other),
            ("grpc-listen", Scope::Other),
        ] {
            assert_eq!(lookup(name).unwrap().scope, scope, "{name}");
            assert!(!lookup(name).unwrap().appendable);
        }
    }

    #[test]
    fn dialin_settings() {
        let mut d = DaemonSettings::default();
        assert_eq!(d.dialin, DialinSettings::default());
        assert!(!d.dialin.enable);
        assert_eq!((d.dialin.heartbeat, d.dialin.heartbeat_misses), (10, 3));
        assert_eq!(d.dialin.drain_timeout, 3600);
        assert_eq!(d.dialin.speed_factor(), 1.0);
        d.set("dialin", "true").unwrap();
        d.set("dialin-heartbeat", "2s").unwrap();
        d.set("dialin-heartbeat-misses", "5").unwrap();
        d.set("dialin-token-file", " /run/keys/dialin ").unwrap();
        d.set("dialin-max-jobs", "8").unwrap();
        d.set("dialin-speed-factor", "2.5").unwrap();
        d.set("dialin-drain-timeout", "0").unwrap();
        assert!(d.dialin.enable);
        assert_eq!((d.dialin.heartbeat, d.dialin.heartbeat_misses), (2, 5));
        assert_eq!(d.dialin.token_file, "/run/keys/dialin");
        assert_eq!(d.dialin.max_jobs, 8);
        assert_eq!(d.dialin.speed_factor(), 2.5);
        assert_eq!(d.dialin.drain_timeout, 0);
        assert!(d.set("dialin-heartbeat", "0").is_err());
        assert!(d.set("dialin-heartbeat-misses", "0").is_err());
        assert!(d.set("dialin-speed-factor", "0").is_err());
        assert!(d.set("dialin-speed-factor", "fast").is_err());
        assert!(is_ekabuild_only("dialin"));
        assert!(is_ekabuild_only("dialin-token-file"));
    }

    #[test]
    fn peer_settings() {
        let mut d = DaemonSettings::default();
        assert_eq!(d.peer, PeerSettings::default());
        assert!(d.peer.listen.is_empty());
        assert_eq!(d.peer.relays, PeerRelays::None);
        assert_eq!(d.peer.max_streams, 64);
        d.set("peer-listen", "[::]:7461, 127.0.0.1:7462").unwrap();
        assert_eq!(
            d.peer.listen,
            [
                "[::]:7461".parse().unwrap(),
                "127.0.0.1:7462".parse().unwrap()
            ]
        );
        assert!(d.set("peer-listen", "localhost").is_err());
        d.set("peer-relays", "default").unwrap();
        assert_eq!(d.peer.relays, PeerRelays::Default);
        d.set("peer-relays", "https://r1.example/ https://r2.example/")
            .unwrap();
        assert_eq!(
            d.peer.relays,
            PeerRelays::Urls(vec![
                "https://r1.example/".into(),
                "https://r2.example/".into()
            ])
        );
        assert!(d.set("peer-relays", "sometimes").is_err());
        d.set("peer-relays", "none").unwrap();
        assert_eq!(d.peer.relays, PeerRelays::None);
        let a = "a".repeat(64);
        let b = "B".repeat(64);
        d.set("peer-allow", &format!("{a}=build,serve")).unwrap();
        d.set("extra-peer-allow", &format!("{b}=orchestrate {a}=build"))
            .unwrap();
        assert_eq!(
            d.peer.roles(&a),
            Some([PeerRole::Build, PeerRole::Serve].into())
        );
        assert_eq!(
            d.peer.roles(&"b".repeat(64)),
            Some([PeerRole::Orchestrate].into())
        );
        assert_eq!(d.peer.roles(&"c".repeat(64)), None);
        assert!(d.set("peer-allow", &format!("{a}=root")).is_err());
        assert!(d.set("peer-allow", "abc=build").is_err());
        assert!(d.set("peer-allow", &a).is_err());
        d.set("peer-max-streams", "8").unwrap();
        assert_eq!(d.peer.max_streams, 8);
        assert_eq!(d.peer.pending_quota, 8 << 30);
        assert_eq!(d.peer.max_ops_per_minute, 60_000);
        d.set("peer-pending-quota", "512M").unwrap();
        assert_eq!(d.peer.pending_quota, 512 << 20);
        assert_eq!(d.peer.bandwidth, 0);
        d.set("peer-bandwidth", "10M").unwrap();
        assert_eq!(d.peer.bandwidth, 10 << 20);
        d.set("peer-max-ops", "0").unwrap();
        assert_eq!(d.peer.max_ops_per_minute, 0);
        assert!(d.set("peer-max-ops", "many").is_err());
        assert!(d.set("peer-max-streams", "0").is_err());
        assert_eq!((d.peer.handshake_rate, d.peer.handshake_burst), (60, 30));
        d.set("peer-handshake-rate", "0").unwrap();
        d.set("peer-handshake-burst", "5").unwrap();
        assert_eq!((d.peer.handshake_rate, d.peer.handshake_burst), (0, 5));
        assert!(d.set("peer-handshake-burst", "0").is_err());
        assert!(d.set("peer-handshake-rate", "fast").is_err());
        // Reservations (M7d WP13): off by default.
        assert!(!d.peer.reservations);
        assert_eq!(d.peer.reserve_ttl, 10);
        d.set("peer-reservations", "on").unwrap();
        assert!(d.peer.reservations);
        assert!(d.set("peer-reservations", "maybe").is_err());
        let (x, y) = ("a".repeat(64), "b".repeat(64));
        d.set("peer-share", &format!("{x}=2 {y}=0.5")).unwrap();
        assert_eq!(d.peer.share, vec![(x.clone(), 2000), (y, 500)]);
        assert!(d.set("peer-share", &format!("{x}=0")).is_err());
        assert!(d.set("peer-share", &format!("{x}=-1")).is_err());
        d.set("peer-reserve-ttl", "30s").unwrap();
        assert_eq!(d.peer.reserve_ttl, 30);
        assert!(d.set("peer-reserve-ttl", "0").is_err());
        d.set("local-reserved-slots", "2").unwrap();
        assert_eq!(d.peer.local_reserved_slots, 2);
        // Daemon-wide: no client may change them.
        for n in [
            "peer-reservations",
            "peer-share",
            "peer-reserve-ttl",
            "local-reserved-slots",
            "peer-listen",
            "peer-relays",
            "peer-allow",
            "peer-max-streams",
            "peer-pending-quota",
            "peer-bandwidth",
            "peer-max-ops",
            "peer-handshake-rate",
            "peer-handshake-burst",
            "dialin",
            "dialin-heartbeat",
            "dialin-heartbeat-misses",
            "dialin-token-file",
            "dialin-max-jobs",
            "dialin-speed-factor",
            "dialin-drain-timeout",
        ] {
            assert_eq!(lookup(n).unwrap().scope, Scope::Other, "{n}");
        }
    }

    #[test]
    fn remote_settings() {
        let mut d = DaemonSettings::default();
        let r = &d.remote;
        assert_eq!(r.keep_intermediates, KeepIntermediates::None);
        assert_eq!(r.keep_intermediates_max_size, 16 << 20);
        assert_eq!((r.inventory_ttl, r.max_delay), (600, 600));
        assert_eq!((r.transfer_connections, r.upload_bandwidth), (2, 0));
        assert_eq!((r.pin_rotate, r.pin_lease, r.quarantine), (1800, 900, 3600));
        assert_eq!((r.transient_retries, r.orchestrator_max_slots), (2, 0));
        assert_eq!(r.idle_timeout, 300);
        assert_eq!(r.query_missing_threshold, 256 << 20);
        assert!(r.trusted_only.is_empty() && !r.defer_substitution);
        assert!(r.upload_secret_key_file.is_empty());

        for (v, want) in [
            ("all", KeepIntermediates::All),
            ("small", KeepIntermediates::Small),
            ("none", KeepIntermediates::None),
        ] {
            d.set("keep-intermediates", v).unwrap();
            assert_eq!(d.remote.keep_intermediates, want);
            assert_eq!(want.as_str(), v);
        }
        assert_eq!(
            d.set("keep-intermediates", "some").unwrap_err().to_string(),
            "setting 'keep-intermediates' has invalid value 'some': expected 'none', 'small' or 'all'"
        );
        d.set("keep-intermediates-max-size", "64M").unwrap();
        assert_eq!(d.remote.keep_intermediates_max_size, 64 << 20);
        d.set("remote-upload-secret-key-file", " /etc/nix/fleet.sec ")
            .unwrap();
        assert_eq!(d.remote.upload_secret_key_file, "/etc/nix/fleet.sec");
        d.set("remote-inventory-ttl", "5m").unwrap();
        d.set("remote-max-delay", "90").unwrap();
        d.set("remote-pin-rotate", "1h").unwrap();
        d.set("remote-pin-lease", "0").unwrap();
        d.set("remote-quarantine", "2h").unwrap();
        d.set("remote-idle-timeout", "30s").unwrap();
        let r = &d.remote;
        assert_eq!(
            (r.inventory_ttl, r.max_delay, r.pin_rotate),
            (300, 90, 3600)
        );
        assert_eq!((r.pin_lease, r.quarantine, r.idle_timeout), (0, 7200, 30));
        assert!(d.set("remote-pin-rotate", "0").is_err());
        assert!(d.set("remote-max-delay", "soon").is_err());
        d.set("remote-transfer-connections", "4").unwrap();
        assert_eq!(d.remote.transfer_connections, 4);
        assert!(d.set("remote-transfer-connections", "0").is_err());
        d.set("remote-upload-bandwidth", "10M").unwrap();
        assert_eq!(d.remote.upload_bandwidth, 10 << 20);
        d.set("remote-transient-retries", "0").unwrap();
        assert_eq!(d.remote.transient_retries, 0);
        assert!(d.set("remote-transient-retries", "-1").is_err());
        d.set("remote-orchestrator-max-slots", "3").unwrap();
        assert_eq!(d.remote.orchestrator_max_slots, 3);
        d.set("remote-query-missing-threshold", "1G").unwrap();
        assert_eq!(d.remote.query_missing_threshold, 1 << 30);
        d.set("remote-defer-substitution", "true").unwrap();
        assert!(d.remote.defer_substitution);

        d.set("remote-trusted-only", "secret-* *-netrc").unwrap();
        d.set("extra-remote-trusted-only", "x?z").unwrap();
        assert_eq!(d.remote.trusted_only, ["secret-*", "*-netrc", "x?z"]);
        assert!(d.remote.is_trusted_only("secret-thing"));
        assert!(d.remote.is_trusted_only("fetch-netrc"));
        assert!(d.remote.is_trusted_only("xyz"));
        assert!(!d.remote.is_trusted_only("xyzz"));
        assert!(!d.remote.is_trusted_only("hello"));
        d.set("remote-trusted-only", "").unwrap();
        assert!(d.remote.trusted_only.is_empty());

        // Daemon-wide: no client can change them.
        for name in [
            "keep-intermediates",
            "keep-intermediates-max-size",
            "remote-upload-secret-key-file",
            "remote-inventory-ttl",
            "remote-transfer-connections",
            "remote-trusted-only",
            "remote-defer-substitution",
        ] {
            assert_eq!(lookup(name).unwrap().scope, Scope::Other, "{name}");
        }
        assert!(lookup("remote-trusted-only").unwrap().appendable);
        assert!(!lookup("keep-intermediates").unwrap().appendable);
    }

    #[test]
    fn build_uid_settings() {
        let mut s = DaemonSettings::default();
        assert_eq!(s.build_uids, BuildUidSettings::default());
        assert_eq!(s.build_uids.broker, UidBrokerKind::Single);
        s.set("build-uid-broker", "subuid").unwrap();
        s.set("build-subuid-range", "100000:65536").unwrap();
        s.set("build-subgid-range", " 200000:10 ").unwrap();
        s.set("build-subuid-slots", "12").unwrap();
        s.set("build-userns-socket", "/run/ekabuild/userns.sock")
            .unwrap();
        s.set("build-userns-spawn", "true").unwrap();
        s.set("build-userns-hold", "30").unwrap();
        let b = &s.build_uids;
        assert_eq!(b.userns_hold, Some(30));
        assert_eq!(b.broker.as_str(), "subuid");
        assert_eq!(b.subuid_range, Some((100_000, 65536)));
        assert_eq!(b.subgid_range, Some((200_000, 10)));
        assert_eq!(b.slots, 12);
        assert_eq!(b.userns_socket, "/run/ekabuild/userns.sock");
        assert!(b.userns_spawn);
        s.set("build-subuid-range", "").unwrap();
        assert_eq!(s.build_uids.subuid_range, None);
        assert!(s.set("build-uid-broker", "root").is_err());
        assert!(s.set("build-subuid-range", "100000").is_err());
        assert!(s.set("build-subuid-range", "a:1").is_err());
        assert_eq!(lookup("build-uid-broker").unwrap().scope, Scope::Other);
    }

    #[test]
    fn globs() {
        for (g, s, want) in [
            ("*", "", true),
            ("*", "abc", true),
            ("a*c", "abbbc", true),
            ("a*c", "abcd", false),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("*b*", "abc", true),
            ("**", "x", true),
            ("abc", "abc", true),
            ("abc", "ab", false),
            ("", "", true),
            ("", "a", false),
        ] {
            assert_eq!(glob_match(g, s), want, "{g} {s}");
        }
    }

    #[test]
    fn other_settings_verbatim() {
        let mut d = DaemonSettings::default();
        d.set("experimental-features", "nix-command").unwrap();
        d.set("extra-experimental-features", "flakes").unwrap();
        assert_eq!(d.other["experimental-features"], "nix-command flakes");
        d.set("build-chroot-dirs", "/a").unwrap();
        assert_eq!(d.other["sandbox-paths"], "/a");
    }

    #[test]
    fn table_has_no_duplicates() {
        let mut seen = std::collections::BTreeSet::new();
        for i in KNOWN_SETTINGS {
            for n in std::iter::once(&i.name).chain(i.aliases) {
                assert!(seen.insert(*n), "duplicate {n}");
            }
        }
    }
}
