//! GC roots: `AddIndirectRoot`, `AddPermRoot` and `FindRoots`.
//!
//! Upstream: `nix:src/libstore/gc.cc` (`addIndirectRoot`, `findRoots`,
//! `findRootsNoTemp`, `findTempRoots`) and
//! `nix:src/libstore/indirect-root-store.cc` (`addPermRoot`). Runtime roots
//! (the `/proc` scan) and the temproots files come with the GC in M2b; temp
//! roots are the in-memory per-session sets.

use std::path::{Component, Path, PathBuf};

use ekabuild_core::{HashAlgo, HashFormat, StorePath};
use ekabuild_wire::daemon::{OpError, Roots};

use crate::add::Hasher;
use crate::state::{Daemon, op_err};

/// `canonPath` without symlink resolution, after `absPath` (relative paths
/// are taken from the daemon's working directory, as upstream).
pub(crate) fn canon_path(p: &str) -> Result<PathBuf, OpError> {
    let p = Path::new(p);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().map_err(op_err)?.join(p)
    };
    let mut out = PathBuf::from("/");
    for c in abs.components() {
        match c {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(n) => out.push(n),
        }
    }
    Ok(out)
}

/// `makeSymlink`: create `link -> target` atomically (via a temporary
/// name and a rename), replacing whatever is at `link`.
fn make_symlink(link: &Path, target: &str) -> Result<(), OpError> {
    let tmp = {
        let mut s = link.as_os_str().to_owned();
        s.push(format!(".tmp-{}-{}", std::process::id(), rand_suffix()));
        PathBuf::from(s)
    };
    if let Some(parent) = link.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| OpError::new(format!("creating directory '{}': {e}", parent.display())))?;
    }
    std::os::unix::fs::symlink(target, &tmp)
        .map_err(|e| OpError::new(format!("creating symlink '{}': {e}", tmp.display())))?;
    std::fs::rename(&tmp, link).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        OpError::new(format!(
            "renaming '{}' to '{}': {e}",
            tmp.display(),
            link.display()
        ))
    })
}

fn rand_suffix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()))
}

impl Daemon {
    fn gcroots_dir(&self) -> PathBuf {
        self.paths.state_dir.join("gcroots")
    }

    fn is_in_store(&self, p: &str) -> bool {
        p.strip_prefix(self.store_dir().as_str())
            .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1)
    }

    /// `toStorePath`: the store path a path inside the store belongs to.
    fn to_store_path(&self, p: &str) -> Option<StorePath> {
        let rest = p
            .strip_prefix(self.store_dir().as_str())?
            .strip_prefix('/')?;
        let base = rest.split('/').next()?;
        StorePath::from_base_name(base).ok()
    }

    /// `addIndirectRoot`: `<state>/gcroots/auto/<nix32 sha1(path)> -> path`.
    pub(crate) fn add_indirect_root(&self, path: &str) -> Result<(), OpError> {
        let path = canon_path(path)?;
        let s = path.to_string_lossy();
        let mut h = Hasher::new(HashAlgo::Sha1);
        h.update(s.as_bytes());
        let name = h.finish().to_string_as(HashFormat::Nix32, false);
        make_symlink(&self.gcroots_dir().join("auto").join(name), &s)
    }

    /// `addPermRoot`: `gc_root -> store path`, registered as an indirect
    /// root. Returns the canonical root.
    pub(crate) fn add_perm_root(&self, path: &StorePath, gc_root: &str) -> Result<String, OpError> {
        let root = canon_path(gc_root)?;
        let root_s = root.to_string_lossy().into_owned();
        if self.is_in_store(&root_s) {
            return Err(OpError::new(format!(
                "creating a garbage collector root ({root_s}) in the Nix store is forbidden \
                 (are you running nix-build inside the store?)"
            )));
        }
        if let Ok(md) = std::fs::symlink_metadata(&root) {
            let ok = md.file_type().is_symlink()
                && std::fs::read_link(&root).is_ok_and(|t| self.is_in_store(&t.to_string_lossy()));
            if !ok {
                return Err(OpError::new(format!(
                    "cannot create symlink '{root_s}'; already exists"
                )));
            }
        }
        make_symlink(&root, &self.print(path))?;
        self.add_indirect_root(&root_s)?;
        Ok(root_s)
    }

    /// `findRoots(censor)`: the gcroots and profiles trees, then temp roots.
    pub(crate) fn find_roots(&self, censor: bool) -> Result<Roots, OpError> {
        let mut roots = Roots::new();
        let auto = self.gcroots_dir().join("auto");
        self.scan_roots(&self.gcroots_dir(), &auto, &mut roots, 0)?;
        self.scan_roots(&self.paths.state_dir.join("profiles"), &auto, &mut roots, 0)?;
        for (session, paths) in self.temp_roots() {
            for p in paths {
                let label = if censor {
                    "{censored}".to_owned()
                } else {
                    format!("{{temp:{session}}}")
                };
                roots.entry(p).or_default().insert(label);
            }
        }
        Ok(roots)
    }

    fn found_root(&self, link: &Path, target: &str, roots: &mut Roots) -> Result<(), OpError> {
        if let Some(sp) = self.to_store_path(target) {
            if self.is_valid(&sp)? {
                roots
                    .entry(sp)
                    .or_default()
                    .insert(link.to_string_lossy().into_owned());
            } else {
                eprintln!(
                    "skipping invalid root from '{}' to '{target}'",
                    link.display()
                );
            }
        }
        Ok(())
    }

    fn scan_roots(
        &self,
        path: &Path,
        auto: &Path,
        roots: &mut Roots,
        depth: usize,
    ) -> Result<(), OpError> {
        if depth > 64 {
            return Ok(());
        }
        let Ok(md) = std::fs::symlink_metadata(path) else {
            return Ok(());
        };
        let ft = md.file_type();
        if ft.is_dir() {
            let Ok(entries) = std::fs::read_dir(path) else {
                return Ok(());
            };
            for e in entries.flatten() {
                self.scan_roots(&e.path(), auto, roots, depth + 1)?;
            }
        } else if ft.is_symlink() {
            let Ok(target) = std::fs::read_link(path) else {
                return Ok(());
            };
            let ts = target.to_string_lossy().into_owned();
            if self.is_in_store(&ts) {
                self.found_root(path, &ts, roots)?;
            } else {
                let target = match path.parent() {
                    Some(parent) if target.is_relative() => parent.join(&target),
                    _ => target,
                };
                if std::fs::symlink_metadata(&target).is_err() {
                    if path.starts_with(auto) {
                        eprintln!(
                            "removing stale link from '{}' to '{}'",
                            path.display(),
                            target.display()
                        );
                        let _ = std::fs::remove_file(path);
                    }
                } else if let Ok(t2) = std::fs::read_link(&target) {
                    let t2 = t2.to_string_lossy().into_owned();
                    if self.is_in_store(&t2) {
                        self.found_root(&target, &t2, roots)?;
                    }
                }
            }
        } else if ft.is_file()
            && let Some(name) = path.file_name()
            && let Ok(sp) = StorePath::from_base_name(&name.to_string_lossy())
            && self.is_valid(&sp)?
        {
            roots
                .entry(sp)
                .or_default()
                .insert(path.to_string_lossy().into_owned());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn canon() {
        assert_eq!(
            canon_path("/a/./b/../c//d").unwrap(),
            PathBuf::from("/a/c/d")
        );
        assert_eq!(canon_path("/..").unwrap(), PathBuf::from("/"));
    }
}
