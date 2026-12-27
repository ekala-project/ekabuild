//! Host-side chroot layout for [`crate::Isolation::Namespaces`], done by the
//! daemon before it spawns the helper: upstream's `setupBuildChroot`
//! (`nix:src/libstore/unix/build/chroot.cc`) plus the `/etc/passwd` and
//! `/etc/group` that `startChild` writes
//! (`nix:src/libstore/linux/build/linux-derivation-builder.cc`).

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::{SANDBOX_GID, SANDBOX_UID};

/// `/etc/hosts` of a sandboxed (non-fixed-output) build.
pub const ETC_HOSTS: &str = "127.0.0.1 localhost\n::1 localhost\n";

/// Parameters of [`prepare_chroot`].
#[derive(Debug, Clone)]
pub struct ChrootParams<'a> {
    /// `<real store>/<drv name>.drv.chroot`; deleted first if it exists.
    pub chroot_parent: &'a Path,
    /// The logical store directory (`/nix/store`).
    pub store_dir: &'a Path,
    /// Not a fixed-output or impure derivation: write `/etc/hosts`.
    pub sandboxed: bool,
    /// `sandbox-build-dir`, the build user's home directory.
    pub sandbox_build_dir: &'a Path,
}

/// The `/etc/passwd` upstream writes for a single-uid sandbox.
pub fn etc_passwd(sandbox_build_dir: &Path) -> String {
    format!(
        "root:x:0:0:Nix build user:{home}:/noshell\n\
         nixbld:x:{SANDBOX_UID}:{SANDBOX_GID}:Nix build user:{home}:/noshell\n\
         nobody:x:65534:65534:Nobody:/:/noshell\n",
        home = sandbox_build_dir.display()
    )
}

/// Make a prepared chroot fit a `uid-range` build (M7a), whose builder is
/// root in its namespace (`sandboxUid() == 0`): the root becomes 0755
/// (`chroot.cc`: 0755 when the build user has more than one id) and
/// `/etc/passwd` and `/etc/group` name uid and gid 0 for `nixbld`, as
/// upstream writes them. The daemon then gives the root and `/etc` to the
/// build's ids (upstream's `chown` and `chownToBuilder(etc)`).
pub fn adapt_for_uid_range(root: &Path, sandbox_build_dir: &Path) -> io::Result<()> {
    fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
    let etc = root.join("etc");
    fs::write(
        etc.join("passwd"),
        format!(
            "root:x:0:0:Nix build user:{home}:/noshell\n\
             nixbld:x:0:0:Nix build user:{home}:/noshell\n\
             nobody:x:65534:65534:Nobody:/:/noshell\n",
            home = sandbox_build_dir.display()
        ),
    )?;
    fs::write(
        etc.join("group"),
        "root:x:0:\nnixbld:!:0:\nnogroup:x:65534:\n",
    )
}

/// The `/etc/group` upstream writes for a single-uid sandbox.
pub fn etc_group() -> String {
    format!("root:x:0:\nnixbld:!:{SANDBOX_GID}:\nnogroup:x:65534:\n")
}

fn mkdir(path: &Path, mode: u32) -> io::Result<()> {
    fs::DirBuilder::new().mode(mode).create(path)?;
    // Independent of the umask.
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn mkdirs(path: &Path, mode: u32) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// Create the chroot and return its root (`<chroot_parent>/root`):
/// the parent 0700, the root 0750, `/tmp` 01777, `/etc` with `passwd`,
/// `group` and (sandboxed only) `hosts`, and the store directory 01775,
/// writable by the builder for its outputs.
pub fn prepare_chroot(p: &ChrootParams<'_>) -> io::Result<PathBuf> {
    match fs::symlink_metadata(p.chroot_parent) {
        Ok(_) => remove_chroot(p.chroot_parent)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    mkdir(p.chroot_parent, 0o700)?;
    let root = p.chroot_parent.join("root");
    mkdir(&root, 0o750)?;
    mkdirs(&root.join("tmp"), 0o1777)?;
    let etc = root.join("etc");
    mkdirs(&etc, 0o755)?;
    if p.sandboxed {
        fs::write(etc.join("hosts"), ETC_HOSTS)?;
    }
    fs::write(etc.join("passwd"), etc_passwd(p.sandbox_build_dir))?;
    fs::write(etc.join("group"), etc_group())?;
    let rel = p.store_dir.strip_prefix("/").unwrap_or(p.store_dir);
    mkdirs(&root.join(rel), 0o1775)?;
    Ok(root)
}

/// Delete a chroot (or any tree the builder wrote), first making every
/// directory in it accessible to its owner: the helper leaves `/etc` 0555,
/// and outputs may contain read-only directories. Never follows symlinks.
pub fn remove_chroot(path: &Path) -> io::Result<()> {
    make_deletable(path)?;
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

fn make_deletable(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.is_dir() {
        return Ok(());
    }
    if meta.permissions().mode() & 0o700 != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    for entry in fs::read_dir(path)? {
        make_deletable(&entry?.path())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("x.drv.chroot");
        let params = ChrootParams {
            chroot_parent: &parent,
            store_dir: Path::new("/nix/store"),
            sandboxed: true,
            sandbox_build_dir: Path::new("/build"),
        };
        // Stale content is replaced, even read-only directories.
        fs::create_dir_all(parent.join("root/etc")).unwrap();
        fs::set_permissions(parent.join("root/etc"), fs::Permissions::from_mode(0o555)).unwrap();
        let root = prepare_chroot(&params).unwrap();
        assert_eq!(root, parent.join("root"));
        let mode = |p: &str| {
            fs::symlink_metadata(parent.join(p))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode(""), 0o700);
        assert_eq!(mode("root"), 0o750);
        assert_eq!(mode("root/tmp"), 0o1777);
        assert_eq!(mode("root/nix/store"), 0o1775);
        assert_eq!(
            fs::read_to_string(root.join("etc/passwd")).unwrap(),
            "root:x:0:0:Nix build user:/build:/noshell\n\
             nixbld:x:1000:100:Nix build user:/build:/noshell\n\
             nobody:x:65534:65534:Nobody:/:/noshell\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/group")).unwrap(),
            "root:x:0:\nnixbld:!:100:\nnogroup:x:65534:\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/hosts")).unwrap(),
            "127.0.0.1 localhost\n::1 localhost\n"
        );

        // A fixed-output derivation gets the host's /etc/hosts instead.
        let root = prepare_chroot(&ChrootParams {
            sandboxed: false,
            ..params
        })
        .unwrap();
        assert!(!root.join("etc/hosts").exists());

        fs::set_permissions(root.join("etc"), fs::Permissions::from_mode(0o555)).unwrap();
        remove_chroot(&parent).unwrap();
        assert!(!parent.exists());
        remove_chroot(&parent).unwrap();
    }
}
