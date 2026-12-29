//! Directories and files from the environment, as upstream resolves them.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use ekabuild_core::store_path::StoreDir;

/// Compiled-in defaults of an upstream build with `localstatedir=/nix/var`
/// and `sysconfdir=/etc` (`nix:src/libstore/meson.build`).
pub const DEFAULT_STORE_DIR: &str = "/nix/store";
/// See [`DEFAULT_STORE_DIR`].
pub const DEFAULT_STATE_DIR: &str = "/nix/var/nix";
/// See [`DEFAULT_STORE_DIR`].
pub const DEFAULT_LOG_DIR: &str = "/nix/var/log/nix";
/// See [`DEFAULT_STORE_DIR`].
pub const DEFAULT_CONF_DIR: &str = "/etc/nix";

/// Errors resolving [`NixPaths`].
#[derive(Debug, thiserror::Error)]
pub enum PathsError {
    /// Upstream `canonStoreDir`: "store directory path %s is not an absolute path".
    #[error("store directory path '{0}' is not an absolute path")]
    StoreDirNotAbsolute(String),
    /// Upstream `canonPath`: "not an absolute path: %s".
    #[error("{var}: not an absolute path: '{value}'")]
    NotAbsolute { var: &'static str, value: String },
    /// An environment variable is not valid UTF-8 where a string is needed.
    #[error("{0} is not valid UTF-8")]
    NotUtf8(&'static str),
}

/// Where the daemon finds its store, state, logs and configuration.
///
/// Every field follows upstream (`nix:src/libstore/globals.cc`,
/// `store-api.cc`, `uds-remote-store.cc`, `libutil/users.cc`), plus
/// `ekabuild_state_dir`. Variables set to the empty string count as unset,
/// as upstream's `getEnvOsNonEmpty`, except where noted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixPaths {
    /// `NIX_STORE_DIR`, else the legacy `NIX_STORE`, else `/nix/store`; must
    /// be absolute; canonicalised (`StoreConfigBase::StoreDirSetting`).
    pub store_dir: StoreDir,
    /// `NIX_STATE_DIR` (default `/nix/var/nix`), canonicalised.
    pub state_dir: PathBuf,
    /// `NIX_LOG_DIR` (default `/nix/var/log/nix`), canonicalised
    /// (`StoreConfig::getLogDir`).
    pub log_dir: PathBuf,
    /// `NIX_CONF_DIR` (default `/etc/nix`), canonicalised (`nixConfDir`).
    pub conf_dir: PathBuf,
    /// `NIX_DAEMON_SOCKET_PATH`, used verbatim, else
    /// `<state_dir>/daemon-socket/socket` (`getDaemonSocketPath`).
    pub daemon_socket: PathBuf,
    /// `EKABUILD_STATE_DIR` (default `<state_dir>/ekabuild`), canonicalised.
    pub ekabuild_state_dir: PathBuf,
    /// The user configuration files, highest priority first
    /// (`nixUserConfFiles`); see [`NixPaths::from_vars`].
    pub user_conf_files: Vec<PathBuf>,
    /// `NIX_CONFIG`: extra configuration applied after every file. Unlike
    /// the directories, an empty value counts as set (upstream `getEnv`).
    pub nix_config: Option<String>,
    /// `NIX_REMOTE`: the default of the `store` setting (upstream default
    /// `auto`). For a daemon it names the store it serves; `daemon` there
    /// makes `--stdio` splice to the daemon socket.
    pub nix_remote: Option<String>,
    /// `NIX_IGNORE_SYMLINK_STORE=1`: default of `allow-symlinked-store`.
    pub ignore_symlink_store: bool,
    /// Where store paths live on disk when that is not [`Self::store_dir`]
    /// (upstream `realStoreDir` of a relocated "chroot" store, e.g.
    /// `--store /some/root`); see [`NixPaths::relocate`].
    pub real_store_dir: Option<PathBuf>,
}

impl NixPaths {
    /// Resolve from the process environment.
    pub fn from_env() -> Result<Self, PathsError> {
        Self::from_vars(|k| std::env::var_os(k))
    }

    /// Resolve from an arbitrary variable lookup (for tests).
    ///
    /// User configuration files, as upstream `nixUserConfFiles`:
    /// `NIX_USER_CONF_FILES` split on `:` if set (an empty element means
    /// `.`, as in `PATH`); otherwise the config home (`NIX_CONFIG_HOME`, else
    /// `$XDG_CONFIG_HOME/nix`, else `$HOME/.config/nix`) followed by
    /// `<dir>/nix` for each element of `XDG_CONFIG_DIRS` (default
    /// `/etc/xdg`), each with `nix.conf` appended. Upstream falls back to the
    /// passwd entry when `$HOME` is unset or owned by someone else; this
    /// crate does no NSS lookups, so with `HOME` unset that entry is skipped.
    pub fn from_vars(get: impl Fn(&str) -> Option<OsString>) -> Result<Self, PathsError> {
        let non_empty = |k: &str| get(k).filter(|v| !v.is_empty());
        let canon_var = |var: &'static str, default: &str| -> Result<PathBuf, PathsError> {
            let v = non_empty(var)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(default));
            canon_path(&v).ok_or_else(|| PathsError::NotAbsolute {
                var,
                value: v.to_string_lossy().into_owned(),
            })
        };

        let store_raw = non_empty("NIX_STORE_DIR")
            .or_else(|| non_empty("NIX_STORE"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_DIR));
        let store_canon = canon_path(&store_raw).ok_or_else(|| {
            PathsError::StoreDirNotAbsolute(store_raw.to_string_lossy().into_owned())
        })?;
        let store_dir = StoreDir::new(
            store_canon
                .to_str()
                .ok_or(PathsError::NotUtf8("NIX_STORE_DIR"))?,
        );

        let state_dir = canon_var("NIX_STATE_DIR", DEFAULT_STATE_DIR)?;
        let log_dir = canon_var("NIX_LOG_DIR", DEFAULT_LOG_DIR)?;
        let conf_dir = canon_var("NIX_CONF_DIR", DEFAULT_CONF_DIR)?;
        let daemon_socket = non_empty("NIX_DAEMON_SOCKET_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join("daemon-socket").join("socket"));
        let ekabuild_default = state_dir.join("ekabuild");
        let ekabuild_state_dir = canon_var(
            "EKABUILD_STATE_DIR",
            ekabuild_default
                .to_str()
                .ok_or(PathsError::NotUtf8("NIX_STATE_DIR"))?,
        )?;

        let user_conf_files = match get("NIX_USER_CONF_FILES") {
            Some(v) => {
                let s = v
                    .into_string()
                    .map_err(|_| PathsError::NotUtf8("NIX_USER_CONF_FILES"))?;
                if s.is_empty() {
                    Vec::new()
                } else {
                    s.split(':')
                        .map(|p| PathBuf::from(if p.is_empty() { "." } else { p }))
                        .collect()
                }
            }
            None => {
                let mut dirs = Vec::new();
                if let Some(d) = get("NIX_CONFIG_HOME") {
                    dirs.push(PathBuf::from(d));
                } else if let Some(d) = get("XDG_CONFIG_HOME") {
                    dirs.push(PathBuf::from(d).join("nix"));
                } else if let Some(h) = get("HOME") {
                    dirs.push(PathBuf::from(h).join(".config").join("nix"));
                }
                let xdg = get("XDG_CONFIG_DIRS").unwrap_or_else(|| "/etc/xdg".into());
                let xdg = xdg
                    .into_string()
                    .map_err(|_| PathsError::NotUtf8("XDG_CONFIG_DIRS"))?;
                dirs.extend(
                    xdg.split(':')
                        .filter(|s| !s.is_empty())
                        .map(|d| Path::new(d).join("nix")),
                );
                dirs.into_iter().map(|d| d.join("nix.conf")).collect()
            }
        };

        let string_var = |k: &'static str| -> Result<Option<String>, PathsError> {
            get(k)
                .map(|v| v.into_string().map_err(|_| PathsError::NotUtf8(k)))
                .transpose()
        };

        Ok(Self {
            store_dir,
            state_dir,
            log_dir,
            conf_dir,
            daemon_socket,
            ekabuild_state_dir,
            user_conf_files,
            nix_config: string_var("NIX_CONFIG")?,
            nix_remote: string_var("NIX_REMOTE")?,
            ignore_symlink_store: get("NIX_IGNORE_SYMLINK_STORE").is_some_and(|v| v == "1"),
            real_store_dir: None,
        })
    }

    /// Serve the local store rooted at `root` (upstream
    /// `LocalFSStoreConfig` with `root`, `nix:src/libstore/local-fs-store.cc`):
    /// the state dir becomes `<root>/nix/var/nix`, the log dir
    /// `<root>/nix/var/log/nix`, the store paths live in `<root>/nix/store`
    /// (`realStoreDir`; also when `store` names another logical store dir,
    /// `nix:src/libstore/include/nix/store/local-fs-store.hh`), the logical
    /// store dir is unchanged unless `store` is given, and ekabuild's state is
    /// `<state>/ekabuild` (`EKABUILD_STATE_DIR` belongs to the daemon's own
    /// store, not to this one). `state`, `log`, `real` and `store` override
    /// these as upstream's store parameters of the same names.
    pub fn relocate(
        &mut self,
        root: &Path,
        params: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), PathsError> {
        let canon = |var: &'static str, p: PathBuf| {
            canon_path(&p).ok_or_else(|| PathsError::NotAbsolute {
                var,
                value: p.to_string_lossy().into_owned(),
            })
        };
        let root = canon("root", root.to_owned())?;
        if let Some(sd) = params.get("store") {
            let c = canon_path(Path::new(sd))
                .ok_or_else(|| PathsError::StoreDirNotAbsolute(sd.clone()))?;
            self.store_dir = StoreDir::new(c.to_str().ok_or(PathsError::NotUtf8("store"))?);
        }
        let state = match params.get("state") {
            Some(p) => canon("state", PathBuf::from(p))?,
            None => root.join("nix/var/nix"),
        };
        self.log_dir = match params.get("log") {
            Some(p) => canon("log", PathBuf::from(p))?,
            None => root.join("nix/var/log/nix"),
        };
        // `realStoreDir` defaults to `<root>/nix/store` whatever `store`
        // says: only the logical store dir follows `?store=`.
        let real = match params.get("real") {
            Some(p) => canon("real", PathBuf::from(p))?,
            None => root.join("nix/store"),
        };
        self.ekabuild_state_dir = state.join("ekabuild");
        self.state_dir = state;
        self.real_store_dir = Some(real);
        Ok(())
    }

    /// `$NIX_CONF_DIR/nix.conf` (`nixConfFile`).
    pub fn nix_conf_file(&self) -> PathBuf {
        self.conf_dir.join("nix.conf")
    }

    /// `<conf_dir>/machines`, the default `builders` file (`@…`).
    pub fn machines_file(&self) -> PathBuf {
        self.conf_dir.join("machines")
    }
}

/// Lexical canonicalisation of an absolute path, as upstream
/// `canonPath(path, resolveSymlinks = false)`: drops `.` and empty
/// components, resolves `..` (never above `/`), removes trailing slashes.
/// Returns `None` for empty or relative paths.
pub fn canon_path(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut out = PathBuf::from("/");
    for c in path.components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::ParentDir => {
                out.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn resolve(vars: &[(&str, &str)]) -> Result<NixPaths, PathsError> {
        let m: HashMap<String, OsString> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).into()))
            .collect();
        NixPaths::from_vars(|k| m.get(k).cloned())
    }

    #[test]
    fn defaults() {
        let p = resolve(&[]).unwrap();
        assert_eq!(p.store_dir.as_str(), "/nix/store");
        assert_eq!(p.state_dir, Path::new("/nix/var/nix"));
        assert_eq!(p.log_dir, Path::new("/nix/var/log/nix"));
        assert_eq!(p.conf_dir, Path::new("/etc/nix"));
        assert_eq!(p.nix_conf_file(), Path::new("/etc/nix/nix.conf"));
        assert_eq!(
            p.daemon_socket,
            Path::new("/nix/var/nix/daemon-socket/socket")
        );
        assert_eq!(p.ekabuild_state_dir, Path::new("/nix/var/nix/ekabuild"));
        assert_eq!(p.user_conf_files, [PathBuf::from("/etc/xdg/nix/nix.conf")]);
        assert_eq!(p.nix_config, None);
        assert!(!p.ignore_symlink_store);
    }

    #[test]
    fn overrides_and_derived_defaults() {
        let p = resolve(&[
            ("NIX_STORE_DIR", "/t/store/"),
            ("NIX_STATE_DIR", "/t/var/./nix//"),
            ("NIX_LOG_DIR", "/t/var/log/../log/nix"),
            ("NIX_CONF_DIR", "/t/etc"),
            ("NIX_CONFIG", ""),
            ("NIX_REMOTE", "daemon"),
            ("NIX_IGNORE_SYMLINK_STORE", "1"),
        ])
        .unwrap();
        assert_eq!(p.store_dir.as_str(), "/t/store");
        assert_eq!(p.state_dir, Path::new("/t/var/nix"));
        assert_eq!(p.log_dir, Path::new("/t/var/log/nix"));
        assert_eq!(p.conf_dir, Path::new("/t/etc"));
        // The socket and ekabuild dir follow the overridden state dir.
        assert_eq!(
            p.daemon_socket,
            Path::new("/t/var/nix/daemon-socket/socket")
        );
        assert_eq!(p.ekabuild_state_dir, Path::new("/t/var/nix/ekabuild"));
        // NIX_CONFIG="" is still "set".
        assert_eq!(p.nix_config.as_deref(), Some(""));
        assert_eq!(p.nix_remote.as_deref(), Some("daemon"));
        assert!(p.ignore_symlink_store);
    }

    #[test]
    fn explicit_socket_and_ekabuild_dir() {
        let p = resolve(&[
            ("NIX_DAEMON_SOCKET_PATH", "rel/dSocket"),
            ("EKABUILD_STATE_DIR", "/srv/eka/"),
        ])
        .unwrap();
        // Used verbatim, like upstream (not canonicalised).
        assert_eq!(p.daemon_socket, Path::new("rel/dSocket"));
        assert_eq!(p.ekabuild_state_dir, Path::new("/srv/eka"));
    }

    #[test]
    fn empty_means_unset_and_legacy_nix_store() {
        let p = resolve(&[
            ("NIX_STORE_DIR", ""),
            ("NIX_STORE", "/legacy"),
            ("NIX_STATE_DIR", ""),
        ])
        .unwrap();
        assert_eq!(p.store_dir.as_str(), "/legacy");
        assert_eq!(p.state_dir, Path::new("/nix/var/nix"));
        let p = resolve(&[("NIX_STORE_DIR", "/a"), ("NIX_STORE", "/b")]).unwrap();
        assert_eq!(p.store_dir.as_str(), "/a");
    }

    #[test]
    fn relative_dirs_rejected() {
        assert!(matches!(
            resolve(&[("NIX_STORE_DIR", "store")]),
            Err(PathsError::StoreDirNotAbsolute(_))
        ));
        assert!(matches!(
            resolve(&[("NIX_STATE_DIR", "var")]),
            Err(PathsError::NotAbsolute {
                var: "NIX_STATE_DIR",
                ..
            })
        ));
        assert!(matches!(
            resolve(&[("EKABUILD_STATE_DIR", "x")]),
            Err(PathsError::NotAbsolute {
                var: "EKABUILD_STATE_DIR",
                ..
            })
        ));
    }

    #[test]
    fn user_conf_files() {
        let p = resolve(&[("HOME", "/home/u"), ("XDG_CONFIG_DIRS", "/a::/b")]).unwrap();
        assert_eq!(
            p.user_conf_files,
            [
                PathBuf::from("/home/u/.config/nix/nix.conf"),
                PathBuf::from("/a/nix/nix.conf"),
                PathBuf::from("/b/nix/nix.conf"),
            ]
        );
        let p = resolve(&[("HOME", "/home/u"), ("XDG_CONFIG_HOME", "/x")]).unwrap();
        assert_eq!(p.user_conf_files[0], Path::new("/x/nix/nix.conf"));
        let p = resolve(&[("XDG_CONFIG_HOME", "/x"), ("NIX_CONFIG_HOME", "/n")]).unwrap();
        assert_eq!(p.user_conf_files[0], Path::new("/n/nix.conf"));
        let p = resolve(&[("NIX_USER_CONF_FILES", "/f1:/f2"), ("HOME", "/h")]).unwrap();
        assert_eq!(
            p.user_conf_files,
            [PathBuf::from("/f1"), PathBuf::from("/f2")]
        );
        let p = resolve(&[("NIX_USER_CONF_FILES", "")]).unwrap();
        assert!(p.user_conf_files.is_empty());
    }

    #[test]
    fn canon() {
        assert_eq!(canon_path(Path::new("/")).unwrap(), Path::new("/"));
        assert_eq!(
            canon_path(Path::new("/../a/./b/../c/")).unwrap(),
            Path::new("/a/c")
        );
        assert!(canon_path(Path::new("")).is_none());
        assert!(canon_path(Path::new("a/b")).is_none());
    }

    fn params(kv: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        kv.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// `nix:src/libstore-tests/local-fs-store.cc` `getStateDir_withRoot`
    /// and the `root` defaults of `local-fs-store.hh`.
    #[test]
    fn relocate_root_defaults() {
        let mut p = resolve(&[("NIX_STATE_DIR", "/s"), ("NIX_LOG_DIR", "/l")]).unwrap();
        p.relocate(Path::new("/foo/bar/"), &params(&[])).unwrap();
        assert_eq!(p.store_dir.as_str(), "/nix/store");
        assert_eq!(p.state_dir, Path::new("/foo/bar/nix/var/nix"));
        assert_eq!(p.log_dir, Path::new("/foo/bar/nix/var/log/nix"));
        assert_eq!(
            p.real_store_dir.as_deref(),
            Some(Path::new("/foo/bar/nix/store"))
        );
        assert_eq!(
            p.ekabuild_state_dir,
            Path::new("/foo/bar/nix/var/nix/ekabuild")
        );
    }

    /// `realStoreDir` is `<root>/nix/store` whatever `?store=` says (an
    /// earlier version used `<root><store dir>`).
    #[test]
    fn relocate_root_with_other_store_dir() {
        let mut p = resolve(&[("NIX_STORE_DIR", "/env/store")]).unwrap();
        p.relocate(Path::new("/r"), &params(&[("store", "/other//store/")]))
            .unwrap();
        assert_eq!(p.store_dir.as_str(), "/other/store");
        assert_eq!(p.real_store_dir.as_deref(), Some(Path::new("/r/nix/store")));
        assert_eq!(p.state_dir, Path::new("/r/nix/var/nix"));
        // `NIX_STORE_DIR` (the global `store` default) does not move it either.
        let mut p = resolve(&[("NIX_STORE_DIR", "/env/store")]).unwrap();
        p.relocate(Path::new("/r"), &params(&[])).unwrap();
        assert_eq!(p.store_dir.as_str(), "/env/store");
        assert_eq!(p.real_store_dir.as_deref(), Some(Path::new("/r/nix/store")));
    }

    /// `state`, `log` and `real` override the root's defaults
    /// (`getStateDir_explicitSetting`), canonicalised as `AbsolutePath`.
    #[test]
    fn relocate_explicit_settings() {
        let mut p = resolve(&[]).unwrap();
        p.relocate(
            Path::new("/r"),
            &params(&[
                ("state", "/custom/state/"),
                ("log", "/custom/./log"),
                ("real", "/custom/x/../real"),
            ]),
        )
        .unwrap();
        assert_eq!(p.state_dir, Path::new("/custom/state"));
        assert_eq!(p.ekabuild_state_dir, Path::new("/custom/state/ekabuild"));
        assert_eq!(p.log_dir, Path::new("/custom/log"));
        assert_eq!(p.real_store_dir.as_deref(), Some(Path::new("/custom/real")));
        assert_eq!(p.store_dir.as_str(), "/nix/store");
        for k in ["state", "log", "real", "store"] {
            let mut p = resolve(&[]).unwrap();
            assert!(
                p.relocate(Path::new("/r"), &params(&[(k, "rel/dir")]))
                    .is_err(),
                "{k}"
            );
        }
    }
}
