//! Which store the daemon serves, and the parameters of its URI (concern
//! 253).
//!
//! Upstream's `nix-daemon` serves `settings.storeUri`
//! (`nix:src/nix/unix/daemon.cc`, `main_nix_daemon`: `resolveStoreConfig(
//! StoreReference{settings.storeUri.get()})`): the `store` setting, whose
//! default is `NIX_REMOTE` or `auto` (`nix:src/libstore/globals.cc`), set in
//! `nix.conf`/`NIX_CONFIG`, by `--option store` or by `--store`.

use ekabuild_config::{DaemonSettings, LoadOptions, NixPaths, load_daemon_config};

use crate::cli::Args;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The store URI the daemon serves, if one is configured (else `auto`):
/// `--store`, then `--option store`, then the `store` setting of the
/// configuration files and `NIX_CONFIG`, then `NIX_REMOTE`. An empty value
/// counts as unset.
pub(crate) fn served_store(args: &Args, paths: &NixPaths) -> Result<Option<String>, BoxError> {
    let set = |v: &str| Some(v.trim().to_owned()).filter(|v| !v.is_empty());
    if let Some(s) = args.store.as_deref().and_then(set) {
        return Ok(Some(s));
    }
    if let Some((_, v)) = args.options.iter().rev().find(|(k, _)| k == "store") {
        return Ok(set(v));
    }
    let is_root = rustix::process::geteuid().is_root();
    let loaded = load_daemon_config(
        paths,
        LoadOptions::for_profile(args.config_profile, is_root),
    )?;
    if let Some(v) = loaded.settings.other.get("store") {
        return Ok(set(v));
    }
    Ok(paths.nix_remote.as_deref().and_then(set))
}

/// What the store URI's parameters set besides settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct StoreParams {
    /// `read-only` (`LocalStoreConfig::readOnly`).
    pub(crate) read_only: bool,
    /// `ignore-gc-delete-failure` (`LocalStoreConfig`, default false): the
    /// GC warns about a path it cannot delete instead of failing.
    pub(crate) ignore_gc_delete_failure: bool,
}

/// Applies the parameters of the served store's URI (`local?k=v`,
/// `/root?k=v`) over `settings`: upstream's `LocalStoreConfig` settings
/// and its bases' (`nix:src/libstore/include/nix/store/local-store.hh`,
/// `store-api.hh`). The root and directory parameters (`root`, `state`,
/// `log`, `real`, `store`) are the caller's. Global settings that are
/// also store settings (`require-sigs`, `build-dir`, `system-features`)
/// set the global; `trusted`, `priority`, `want-mass-query` and
/// `path-info-cache-size` only matter to a store used as a substituter or
/// to a client's cache (the daemon sets `path-info-cache-size` to 0
/// anyway, `runDaemon`), so they are checked and have no effect. Anything
/// else warns as upstream's `warnUnknownSettings`.
pub(crate) fn apply_store_params(
    settings: &mut DaemonSettings,
    params: &[(String, String)],
) -> Result<StoreParams, BoxError> {
    use ekabuild_config::settings::{parse_bool, parse_int};
    let mut out = StoreParams::default();
    let bad = |k: &str, e: &dyn std::fmt::Display| -> BoxError {
        format!("store setting '{k}': {e}").into()
    };
    for (k, v) in params {
        match k.as_str() {
            "read-only" => out.read_only = parse_bool(k, v).map_err(|e| bad(k, &e))?,
            "ignore-gc-delete-failure" => {
                out.ignore_gc_delete_failure = parse_bool(k, v).map_err(|e| bad(k, &e))?;
            }
            "trusted" | "want-mass-query" => {
                parse_bool(k, v).map_err(|e| bad(k, &e))?;
            }
            "priority" | "path-info-cache-size" => {
                parse_int::<i32>(k, v).map_err(|e| bad(k, &e))?;
            }
            _ => match settings.set(k, v) {
                Ok(Some(_)) => {}
                Ok(None) => eprintln!("warning: unknown setting '{k}'"),
                Err(e) => return Err(bad(k, &e)),
            },
        }
    }
    Ok(out)
}

/// `LocalStore::LocalStore` (`nix:src/libstore/local-store.cc`): unless
/// `allow-symlinked-store` (default: `NIX_IGNORE_SYMLINK_STORE=1`), the
/// real store dir and its parents must not be symlinks.
pub(crate) fn check_symlinked_store(
    settings: &DaemonSettings,
    paths: &NixPaths,
) -> Result<(), BoxError> {
    let allowed = match settings.other.get("allow-symlinked-store") {
        Some(v) => ekabuild_config::settings::parse_bool("allow-symlinked-store", v.trim())
            .map_err(|e| format!("setting 'allow-symlinked-store': {e}"))?,
        None => paths.ignore_symlink_store,
    };
    if allowed {
        return Ok(());
    }
    let real = paths
        .real_store_dir
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from(paths.store_dir.as_str()));
    let mut p = real.as_path();
    loop {
        if p.symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return Err(format!(
                "the path \"{}\" is a symlink; this is not allowed for the Nix store and its parent directories",
                p.display()
            )
            .into());
        }
        match p.parent() {
            Some(parent) if parent != p && parent.parent().is_some() => p = parent,
            _ => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn kv(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn store_params() {
        let mut s = DaemonSettings::new(false, std::path::Path::new("/etc/nix"));
        let p = apply_store_params(
            &mut s,
            &kv(&[
                ("trusted", "true"),
                ("priority", "10"),
                ("path-info-cache-size", "0"),
                ("want-mass-query", "false"),
                ("ignore-gc-delete-failure", "true"),
                ("require-sigs", "false"),
            ]),
        )
        .unwrap();
        assert!(p.ignore_gc_delete_failure && !p.read_only);
        assert!(!s.require_sigs);
        assert!(apply_store_params(&mut s, &kv(&[("priority", "high")])).is_err());
        assert!(apply_store_params(&mut s, &kv(&[("trusted", "maybe")])).is_err());
        let p = apply_store_params(&mut s, &kv(&[("read-only", "true")])).unwrap();
        assert!(p.read_only && !p.ignore_gc_delete_failure);
    }

    #[test]
    fn symlinked_store() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().join("real");
        std::fs::create_dir_all(real.join("store")).unwrap();
        std::os::unix::fs::symlink(&real, t.path().join("link")).unwrap();
        let mut paths = NixPaths::from_vars(|_| None).unwrap();
        let mut s = DaemonSettings::new(false, std::path::Path::new("/etc/nix"));
        paths.real_store_dir = Some(real.join("store"));
        paths.ignore_symlink_store = false;
        assert!(check_symlinked_store(&s, &paths).is_ok());
        paths.real_store_dir = Some(t.path().join("link/store"));
        let e = check_symlinked_store(&s, &paths).unwrap_err().to_string();
        assert_eq!(
            e,
            format!(
                "the path \"{}\" is a symlink; this is not allowed for the Nix store and its parent directories",
                t.path().join("link").display()
            )
        );
        paths.ignore_symlink_store = true;
        assert!(check_symlinked_store(&s, &paths).is_ok());
        s.set("allow-symlinked-store", "false").unwrap();
        assert!(check_symlinked_store(&s, &paths).is_err());
        s.set("allow-symlinked-store", "true").unwrap();
        paths.ignore_symlink_store = false;
        assert!(check_symlinked_store(&s, &paths).is_ok());
    }
}
