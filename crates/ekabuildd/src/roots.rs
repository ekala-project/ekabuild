//! GC roots: `AddIndirectRoot` and `AddPermRoot` (`FindRoots` is in
//! [`crate::gc`]).
//!
//! Upstream: `nix:src/libstore/gc.cc` (`addIndirectRoot`) and
//! `nix:src/libstore/indirect-root-store.cc` (`addPermRoot`).

use std::path::{Component, Path, PathBuf};

use ekabuild_core::StorePath;
use ekabuild_gc::paths::is_in_store;
use ekabuild_wire::daemon::OpError;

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
    /// `addIndirectRoot` (op 12): `<state>/gcroots/auto/<nix32 sha1(path)>
    /// -> path`, through [`ekabuild_gc::GcLayout::add_indirect_root`].
    pub(crate) fn add_indirect_root(&self, path: &str) -> Result<(), OpError> {
        let path = canon_path(path)?;
        self.gc_layout.add_indirect_root(&path).map_err(op_err)?;
        Ok(())
    }

    /// `addPermRoot`: `gc_root -> store path`, registered as an indirect
    /// root. Returns the canonical root. The caller temp-roots the path.
    pub(crate) fn add_perm_root(&self, path: &StorePath, gc_root: &str) -> Result<String, OpError> {
        let root = canon_path(gc_root)?;
        let root_s = root.to_string_lossy().into_owned();
        if is_in_store(self.store_dir(), &root_s) {
            return Err(OpError::new(format!(
                "creating a garbage collector root ({root_s}) in the Nix store is forbidden \
                 (are you running nix-build inside the store?)"
            )));
        }
        if let Ok(md) = std::fs::symlink_metadata(&root) {
            let ok = md.file_type().is_symlink()
                && std::fs::read_link(&root)
                    .is_ok_and(|t| is_in_store(self.store_dir(), &t.to_string_lossy()));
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
