//! Lexical path helpers that mirror upstream's `isInStore`, `toStorePath`,
//! `parseStorePath` (with `canonPath`) and the store-path regex used on
//! `/proc/<pid>/environ`.

use std::path::{Component, Path, PathBuf};

use ekabuild_core::store_path::StorePathError;
use ekabuild_core::{StoreDir, StorePath};

/// Lexical `canonPath` without symlink resolution
/// (`nix:src/libutil/file-system.cc`): drops empty and `.` components and
/// resolves `..` against the preceding component. `None` if `path` is not
/// absolute.
pub(crate) fn canon_path(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    let mut out = String::with_capacity(path.len());
    for p in &parts {
        out.push('/');
        out.push_str(p);
    }
    if out.is_empty() {
        out.push('/');
    }
    Some(out)
}

/// `canonPath` on a `Path`, as used by upstream `absPath(target, &dir)`.
pub(crate) fn canon_path_buf(path: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for c in path.components() {
        match c {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(n) => out.push(n),
        }
    }
    out
}

/// Upstream `absPath(path, &dir)`: join a relative path onto `dir`, then
/// canonicalise lexically.
pub(crate) fn abs_path(path: &Path, dir: &Path) -> PathBuf {
    if path.is_absolute() {
        canon_path_buf(path)
    } else {
        canon_path_buf(&dir.join(path))
    }
}

/// Upstream `parseStorePath`: canonicalise, then require the parent to be the
/// store dir exactly (`nix:src/libstore/store-dir-config.cc`).
pub fn parse_store_path(store_dir: &StoreDir, path: &str) -> Result<StorePath, StorePathError> {
    let not_in_store =
        || StorePathError::NotInStore(path.to_owned(), store_dir.as_str().to_owned());
    let canon = canon_path(path).ok_or_else(not_in_store)?;
    let (parent, base) = canon.rsplit_once('/').ok_or_else(not_in_store)?;
    let parent = if parent.is_empty() { "/" } else { parent };
    if parent != store_dir.as_str() {
        return Err(not_in_store());
    }
    StorePath::from_base_name(base)
}

/// Upstream `maybeParseStorePath`.
pub fn maybe_parse_store_path(store_dir: &StoreDir, path: &str) -> Option<StorePath> {
    parse_store_path(store_dir, path).ok()
}

/// Upstream `isInStore` = `isInDir(path, storeDir)`: a lexical check that the
/// first component below the store dir is a real name (not `.`/`..`).
pub fn is_in_store(store_dir: &StoreDir, path: &str) -> bool {
    let Some(rest) = path
        .strip_prefix(store_dir.as_str())
        .and_then(|r| r.strip_prefix('/'))
    else {
        return false;
    };
    match rest.split('/').find(|c| !c.is_empty()) {
        Some(first) => first != "." && first != "..",
        None => false,
    }
}

/// Upstream `toStorePath(path).first` for a path already known to be in the
/// store: the store path that `path` (possibly a subpath) belongs to. `None`
/// where upstream throws `BadStorePath`.
pub fn to_store_path(store_dir: &StoreDir, path: &str) -> Option<StorePath> {
    if !is_in_store(store_dir, path) {
        return None;
    }
    let start = store_dir.as_str().len() + 1;
    let head = match path[start..].find('/') {
        Some(i) => &path[..start + i],
        None => path,
    };
    maybe_parse_store_path(store_dir, head)
}

/// All leftmost, non-overlapping matches of upstream's `makeStorePathRegex`,
/// `<storeDir>/[0-9a-z]+[0-9a-zA-Z\+\-\._\?=]*`
/// (`nix:src/libstore/local-gc-private.hh`), in `haystack`.
pub(crate) fn scan_store_paths(store_dir: &StoreDir, haystack: &[u8]) -> Vec<String> {
    let prefix = format!("{}/", store_dir.as_str());
    let prefix = prefix.as_bytes();
    let first_ok = |c: u8| c.is_ascii_digit() || c.is_ascii_lowercase();
    let rest_ok = |c: u8| c.is_ascii_alphanumeric() || b"+-._?=".contains(&c);
    let mut out = Vec::new();
    let mut i = 0;
    while i + prefix.len() < haystack.len() {
        if &haystack[i..i + prefix.len()] == prefix && first_ok(haystack[i + prefix.len()]) {
            let mut end = i + prefix.len() + 1;
            while end < haystack.len() && rest_ok(haystack[end]) {
                end += 1;
            }
            // The match is ASCII after a UTF-8 store dir.
            out.push(String::from_utf8_lossy(&haystack[i..end]).into_owned());
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

/// Upstream `isInDir` on already-built paths (lexical, component-wise).
pub(crate) fn is_in_dir(path: &Path, dir: &Path) -> bool {
    path != dir && path.starts_with(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "7rjj86a15146cq1d3qy068lml7n8ykzm";

    fn sd() -> StoreDir {
        StoreDir::default()
    }

    #[test]
    fn canon() {
        assert_eq!(canon_path("/a//b/./c/../d/").as_deref(), Some("/a/b/d"));
        assert_eq!(canon_path("/..").as_deref(), Some("/"));
        assert_eq!(canon_path("rel"), None);
        assert_eq!(
            abs_path(Path::new("../x/./y"), Path::new("/s/gcroots/auto")),
            PathBuf::from("/s/gcroots/x/y")
        );
    }

    #[test]
    fn store_path_parsing() {
        let p = format!("/nix/store/{H}-foo");
        assert!(maybe_parse_store_path(&sd(), &p).is_some());
        assert!(maybe_parse_store_path(&sd(), &format!("/nix/store//{H}-foo/")).is_some());
        assert!(maybe_parse_store_path(&sd(), &format!("/nix/store/{H}-foo/bin")).is_none());
        assert!(maybe_parse_store_path(&sd(), &format!("nix/store/{H}-foo")).is_none());
        assert!(maybe_parse_store_path(&sd(), "/nix/store/.links").is_none());
        assert!(is_in_store(&sd(), &format!("{p}/bin/sh")));
        assert!(!is_in_store(&sd(), "/nix/store"));
        assert!(!is_in_store(&sd(), "/nix/store/"));
        assert!(!is_in_store(&sd(), "/nix/storex/a"));
        assert!(!is_in_store(&sd(), "/nix/store/../etc"));
        assert_eq!(
            to_store_path(&sd(), &format!("{p}/bin/sh\n")).map(|s| s.to_string()),
            Some(format!("{H}-foo"))
        );
        // A trailing newline in the base name is a bad store path.
        assert_eq!(to_store_path(&sd(), &format!("{p}\n")), None);
    }

    #[test]
    fn regex_scan() {
        let env =
            format!("PATH=/nix/store/{H}-a/bin:/nix/store/{H}-b\0X=/nix/store/\0Y=/nix/store/Abc");
        assert_eq!(
            scan_store_paths(&sd(), env.as_bytes()),
            vec![format!("/nix/store/{H}-a"), format!("/nix/store/{H}-b")]
        );
    }
}
