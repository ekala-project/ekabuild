//! Loading the daemon configuration (`nix:src/libstore/globals.cc`,
//! `loadConfFile`, and `AbstractConfig::applyConfig` in
//! `nix:src/libutil/configuration.cc`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::parse::{ParseError, parse_config};
use crate::paths::NixPaths;
use crate::settings::{DaemonSettings, ValueError};

/// Errors that make the configuration unusable (fatal at startup, as
/// upstream).
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A syntax or include error.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// A known setting with an invalid value.
    #[error("{source} (in '{origin}')")]
    Value { source: ValueError, origin: PathBuf },
}

/// A non-fatal problem found while loading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigWarning {
    /// Upstream `warnUnknownSettings`: "unknown setting '%s'".
    UnknownSetting {
        /// The name as written.
        name: String,
        /// Its last value.
        value: String,
    },
}

impl std::fmt::Display for ConfigWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownSetting { name, .. } => write!(f, "unknown setting '{name}'"),
        }
    }
}

/// Which sources [`load_daemon_config`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadOptions {
    /// Whether the daemon runs as root (affects defaults only).
    pub is_root: bool,
    /// Read the user configuration files ([`NixPaths::user_conf_files`]).
    ///
    /// Upstream's daemon **does** read them, even as root:
    /// `initNix` → `initLibStore` → `loadConfFile` applies
    /// `$NIX_CONF_DIR/nix.conf`, then `nixUserConfFiles()` (for root
    /// typically `~root/.config/nix/nix.conf` and
    /// `/etc/xdg/nix/nix.conf`), then `NIX_CONFIG`; `nix-daemon` does not
    /// opt out. [`LoadOptions::upstream`] keeps that for fidelity;
    /// set this to `false` to read only the system file and `NIX_CONFIG`.
    pub user_files: bool,
}

impl LoadOptions {
    /// Upstream behaviour: user files included.
    pub fn upstream(is_root: bool) -> Self {
        Self {
            is_root,
            user_files: true,
        }
    }
}

/// The result of loading: typed settings plus warnings.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    /// The effective settings.
    pub settings: DaemonSettings,
    /// Non-fatal problems, sorted by setting name as upstream reports them.
    pub warnings: Vec<ConfigWarning>,
}

/// Accumulates configuration sources in order, as upstream's global config.
#[derive(Debug, Clone)]
pub struct ConfigLoader {
    settings: DaemonSettings,
    /// Upstream `unknownSettings` is a `std::map`: one entry per name,
    /// last value wins, reported sorted.
    unknown: BTreeMap<String, String>,
}

impl ConfigLoader {
    /// Start from upstream defaults.
    pub fn new(defaults: DaemonSettings) -> Self {
        Self {
            settings: defaults,
            unknown: BTreeMap::new(),
        }
    }

    /// Apply configuration text from `origin`, as
    /// `AbstractConfig::applyConfig`: `experimental-features` and
    /// `extra-experimental-features` first, then everything else in order;
    /// later assignments override earlier ones.
    pub fn apply(&mut self, contents: &str, origin: &Path) -> Result<(), ConfigError> {
        let entries = parse_config(contents, origin)?;
        let is_xp = |n: &str| n == "experimental-features" || n == "extra-experimental-features";
        let (xp, rest): (Vec<_>, Vec<_>) = entries.into_iter().partition(|e| is_xp(&e.name));
        for e in xp.into_iter().chain(rest) {
            match self.settings.set(&e.name, &e.value) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    self.unknown.insert(e.name, e.value);
                }
                Err(source) => {
                    return Err(ConfigError::Value {
                        source,
                        origin: e.origin,
                    });
                }
            }
        }
        Ok(())
    }

    /// Apply a file if it can be read; read errors (including a missing
    /// file) are ignored, as upstream's `applyConfigFile`.
    pub fn apply_file(&mut self, path: &Path) -> Result<(), ConfigError> {
        match std::fs::read(path) {
            Ok(bytes) => self.apply(&String::from_utf8_lossy(&bytes), path),
            Err(_) => Ok(()),
        }
    }

    /// Finish, producing the settings and warnings.
    pub fn finish(self) -> LoadedConfig {
        LoadedConfig {
            settings: self.settings,
            warnings: self
                .unknown
                .into_iter()
                .map(|(name, value)| ConfigWarning::UnknownSetting { name, value })
                .collect(),
        }
    }
}

/// Load the daemon configuration as upstream `loadConfFile`:
/// `$NIX_CONF_DIR/nix.conf`, then (if enabled) the user files from lowest
/// to highest priority (i.e. `user_conf_files` in reverse), then
/// `NIX_CONFIG` (newline-separated, origin `NIX_CONFIG`).
pub fn load_daemon_config(
    paths: &NixPaths,
    opts: LoadOptions,
) -> Result<LoadedConfig, ConfigError> {
    let mut loader = ConfigLoader::new(DaemonSettings::new(opts.is_root, &paths.conf_dir));
    loader.apply_file(&paths.nix_conf_file())?;
    if opts.user_files {
        for f in paths.user_conf_files.iter().rev() {
            loader.apply_file(f)?;
        }
    }
    if let Some(cfg) = &paths.nix_config {
        loader.apply(cfg, Path::new("NIX_CONFIG"))?;
    }
    Ok(loader.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::SandboxMode;
    use std::collections::HashMap;
    use std::ffi::OsString;

    fn paths(vars: &[(&str, &str)]) -> NixPaths {
        let m: HashMap<String, OsString> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).into()))
            .collect();
        NixPaths::from_vars(|k| m.get(k).cloned()).unwrap()
    }

    #[test]
    fn full_load_order() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("etc");
        std::fs::create_dir(&conf).unwrap();
        std::fs::write(
            conf.join("nix.conf"),
            "max-jobs = 2\ncores = 3\nsubstituters = https://a\n!include extra.conf\nfrobnicate = 1\n",
        )
        .unwrap();
        std::fs::write(
            conf.join("extra.conf"),
            "extra-substituters = https://b\nsandbox = relaxed\n",
        )
        .unwrap();
        let u1 = dir.path().join("u1.conf");
        let u2 = dir.path().join("u2.conf");
        std::fs::write(&u1, "cores = 5\n").unwrap();
        std::fs::write(&u2, "cores = 4\nkeep-going = true\n").unwrap();
        let p = paths(&[
            ("NIX_CONF_DIR", conf.to_str().unwrap()),
            (
                "NIX_USER_CONF_FILES",
                &format!("{}:{}:/nonexistent", u1.display(), u2.display()),
            ),
            (
                "NIX_CONFIG",
                "extra-substituters = https://c\nmax-jobs = 7\nzzz-unknown = 1\nfrobnicate = 2",
            ),
        ]);
        let l = load_daemon_config(&p, LoadOptions::upstream(false)).unwrap();
        let s = &l.settings;
        assert_eq!(s.max_jobs, 7);
        // The first user file has the highest priority.
        assert_eq!(s.cores, 5);
        assert!(s.keep_going);
        assert_eq!(s.sandbox, SandboxMode::Relaxed);
        assert_eq!(s.substituters, ["https://a", "https://b", "https://c"]);
        assert_eq!(
            l.warnings
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "unknown setting 'frobnicate'",
                "unknown setting 'zzz-unknown'"
            ]
        );
        assert_eq!(
            l.warnings[0],
            ConfigWarning::UnknownSetting {
                name: "frobnicate".into(),
                value: "2".into()
            }
        );

        let l = load_daemon_config(
            &p,
            LoadOptions {
                is_root: true,
                user_files: false,
            },
        )
        .unwrap();
        assert_eq!(l.settings.cores, 3);
        assert!(!l.settings.keep_going);
        assert_eq!(l.settings.build_users_group, "nixbld");
    }

    #[test]
    fn missing_system_file_is_fine() {
        let p = paths(&[
            ("NIX_CONF_DIR", "/nonexistent/etc"),
            ("NIX_USER_CONF_FILES", ""),
        ]);
        let l = load_daemon_config(&p, LoadOptions::upstream(false)).unwrap();
        assert_eq!(
            l.settings,
            DaemonSettings::new(false, Path::new("/nonexistent/etc"))
        );
        assert!(l.warnings.is_empty());
    }

    #[test]
    fn errors_are_fatal() {
        let p = paths(&[
            ("NIX_CONF_DIR", "/nonexistent/etc"),
            ("NIX_USER_CONF_FILES", ""),
            ("NIX_CONFIG", "require-sigs = maybe"),
        ]);
        let e = load_daemon_config(&p, LoadOptions::upstream(false)).unwrap_err();
        assert!(matches!(e, ConfigError::Value { .. }));
        assert!(e.to_string().contains("NIX_CONFIG"), "{e}");
        let p = paths(&[("NIX_CONF_DIR", "/nonexistent/etc"), ("NIX_CONFIG", "a b")]);
        assert!(matches!(
            load_daemon_config(&p, LoadOptions::upstream(false)),
            Err(ConfigError::Parse(ParseError::Syntax { .. }))
        ));
    }

    #[test]
    fn extra_ordering_across_sources() {
        // `extra-` before a plain assignment is overwritten by it; after it,
        // it appends.
        let mut l = ConfigLoader::new(DaemonSettings::default());
        l.apply(
            "extra-trusted-users = a\ntrusted-users = b\nextra-trusted-users = c\n",
            Path::new("/x"),
        )
        .unwrap();
        l.apply("extra-trusted-users = d", Path::new("NIX_CONFIG"))
            .unwrap();
        assert_eq!(l.finish().settings.trusted_users, ["b", "c", "d"]);
    }

    #[test]
    fn experimental_features_applied_first() {
        let mut l = ConfigLoader::new(DaemonSettings::default());
        l.apply(
            "extra-experimental-features = b\nexperimental-features = a\n",
            Path::new("/x"),
        )
        .unwrap();
        // Within the xp group order is kept: `b` is appended to the default
        // and then replaced by `a`.
        assert_eq!(l.finish().settings.other["experimental-features"], "a");
    }
}
