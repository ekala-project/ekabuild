//! `builtin:buildenv`: a profile's symlink tree
//! (`nix:src/libstore/builtins/buildenv.cc`).
//!
//! The tree is built in memory first (upstream's `MemorySourceAccessor`),
//! then written out, then `manifest.nix` is linked to the `manifest`
//! attribute. Semantics, exactly as upstream:
//!
//! - packages are processed in `(priority, path)` order; inactive ones are
//!   skipped; packages named in `nix-support/propagated-user-env-packages`
//!   are added afterwards, in rounds, with priorities 1000, 1001, …;
//! - names starting with `.` and the special files (`propagated-build-inputs`,
//!   `nix-support`, `perllocal.pod`, `info/dir`, `log`, `manifest.nix`,
//!   `manifest.json`) are skipped; dangling symlinks are skipped with a
//!   warning;
//! - a directory merges into an existing directory, or replaces a symlink to
//!   a directory by a real directory holding the links of both; a file
//!   colliding with a file of the **same** priority is an error, otherwise the
//!   lower priority *number* wins.
//!
//! One divergence: entries are visited in name order, not `readdir` order.
//! That only changes *which* of several collisions is reported.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use ekabuild_nar::NAR_MAX_DEPTH;

use crate::attrs::Attrs;
use crate::error::{Error, hl, hl_path, quoted, warn};

/// A package to link into the profile (`Package`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub path: PathBuf,
    pub active: bool,
    pub priority: i32,
}

/// A node of the in-memory profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Directory(BTreeMap<OsString, Node>),
    Symlink(PathBuf),
}

/// `BuildEnvFileConflictError`'s message.
pub fn conflict_message(a: &Path, b: &Path) -> String {
    format!(
        "Unable to build profile. There is a conflict for the following files:\n\n  {}\n  {}",
        hl_path(a),
        hl_path(b)
    )
}

struct State {
    priorities: HashMap<String, i32>,
    symlinks: u64,
}

/// `CanonPath` of a child.
fn child(dst: &str, name: &OsStr) -> String {
    let n = name.to_string_lossy();
    if dst == "/" {
        format!("/{n}")
    } else {
        format!("{dst}/{n}")
    }
}

fn read_dir_sorted(dir: &Path) -> io::Result<Vec<OsString>> {
    let mut v = std::fs::read_dir(dir)?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    v.sort();
    Ok(v)
}

/// `createLinks`.
fn create_links(
    state: &mut State,
    src_dir: &Path,
    dst_path: &str,
    dst: &mut BTreeMap<OsString, Node>,
    priority: i32,
    depth: usize,
) -> Result<(), Error> {
    let names = match read_dir_sorted(src_dir) {
        Ok(n) => n,
        Err(e) if e.raw_os_error() == Some(20) => {
            // ENOTDIR
            warn(&format!(
                "not including {} in the user environment because it's not a directory",
                quoted(src_dir)
            ));
            return Ok(());
        }
        Err(e) => {
            return Err(Error::io(
                format!("opening directory {}", hl_path(src_dir)),
                &e,
            ));
        }
    };

    for name in names {
        if name.as_bytes().first() == Some(&b'.') {
            continue;
        }
        let src_file = src_dir.join(&name);
        let dst_file = child(dst_path, &name);

        let src_meta = match std::fs::metadata(&src_file) {
            Ok(m) => m,
            Err(e) if matches!(e.raw_os_error(), Some(2 | 20)) => {
                // `maybeStat`: ENOENT/ENOTDIR mean "absent".
                warn(&format!("skipping dangling symlink '{dst_file}'"));
                continue;
            }
            Err(e) => {
                return Err(Error::io(
                    format!("getting status of {}", hl_path(&src_file)),
                    &e,
                ));
            }
        };

        let n = name.as_bytes();
        if n == b"propagated-build-inputs"
            || n == b"nix-support"
            || n == b"perllocal.pod"
            || (n == b"dir" && src_dir.file_name() == Some(OsStr::new("info")))
            || n == b"log"
            || n == b"manifest.nix"
            || n == b"manifest.json"
        {
            continue;
        }

        if depth + 1 >= NAR_MAX_DEPTH {
            return Err(Error::new(format!(
                "path '{}' exceeds maximum NAR directory depth of {}",
                hl(&dst_file),
                hl(NAR_MAX_DEPTH)
            )));
        }

        if src_meta.is_dir() {
            match dst.get_mut(&name) {
                Some(Node::Directory(sub)) => {
                    create_links(state, &src_file, &dst_file, sub, priority, depth + 1)?;
                    continue;
                }
                Some(node @ Node::Symlink(_)) => {
                    let Node::Symlink(link) = &*node else {
                        continue;
                    };
                    let target = std::fs::canonicalize(link)
                        .map_err(|e| Error::io(format!("canonicalising {}", hl_path(link)), &e))?;
                    let is_dir = std::fs::symlink_metadata(&target)
                        .map_err(|e| {
                            Error::io(format!("getting status of {}", hl_path(&target)), &e)
                        })?
                        .is_dir();
                    if !is_dir {
                        return Err(Error::new(format!(
                            "collision between {} and non-directory {}",
                            hl_path(&src_file),
                            hl_path(&target)
                        )));
                    }
                    let mut sub = BTreeMap::new();
                    let prev = state.priorities.get(&dst_file).copied().unwrap_or(0);
                    create_links(state, &target, &dst_file, &mut sub, prev, depth + 1)?;
                    create_links(state, &src_file, &dst_file, &mut sub, priority, depth + 1)?;
                    *node = Node::Directory(sub);
                    continue;
                }
                None => {}
            }
        } else {
            match dst.get(&name) {
                Some(Node::Symlink(link)) => {
                    let prev = state.priorities.get(&dst_file).copied().unwrap_or(0);
                    if prev == priority {
                        return Err(Error::new(conflict_message(link, &src_file)));
                    }
                    if prev < priority {
                        continue;
                    }
                }
                Some(Node::Directory(_)) => {
                    return Err(Error::new(format!(
                        "collision between non-directory {} and directory '{}'",
                        hl_path(&src_file),
                        hl(&dst_file)
                    )));
                }
                None => {}
            }
        }

        dst.insert(name, Node::Symlink(src_file));
        state.priorities.insert(dst_file, priority);
        state.symlinks += 1;
    }
    Ok(())
}

/// `addPkg`.
fn add_pkg(
    state: &mut State,
    root: &mut BTreeMap<OsString, Node>,
    done: &mut BTreeSet<PathBuf>,
    postponed: &mut BTreeSet<PathBuf>,
    pkg_dir: &Path,
    priority: i32,
) -> Result<(), Error> {
    if !done.insert(pkg_dir.to_owned()) {
        return Ok(());
    }
    create_links(state, pkg_dir, "/", root, priority, 0)?;
    let f = pkg_dir.join("nix-support/propagated-user-env-packages");
    match std::fs::read(&f) {
        Ok(data) => {
            for p in data
                .split(|b| *b == b' ' || *b == b'\n')
                .filter(|t| !t.is_empty())
            {
                let p = PathBuf::from(OsStr::from_bytes(p));
                if !done.contains(&p) {
                    postponed.insert(p);
                }
            }
        }
        // ENOENT, ENOTDIR
        Err(e) if matches!(e.raw_os_error(), Some(2 | 20)) => {}
        Err(e) => return Err(Error::io(format!("reading file {}", hl_path(&f)), &e)),
    }
    Ok(())
}

/// `buildProfile`: the profile's tree (the root is always a directory).
pub fn build_profile(mut pkgs: Vec<Package>) -> Result<BTreeMap<OsString, Node>, Error> {
    let mut root = BTreeMap::new();
    let mut state = State {
        priorities: HashMap::new(),
        symlinks: 0,
    };
    let mut done: BTreeSet<PathBuf> = BTreeSet::new();
    let mut postponed: BTreeSet<PathBuf> = BTreeSet::new();

    pkgs.sort_by(|a, b| (a.priority, &a.path).cmp(&(b.priority, &b.path)));
    for pkg in pkgs.iter().filter(|p| p.active) {
        add_pkg(
            &mut state,
            &mut root,
            &mut done,
            &mut postponed,
            &pkg.path,
            pkg.priority,
        )?;
    }

    let mut priority_counter = 1000;
    while !postponed.is_empty() {
        let pkg_dirs = std::mem::take(&mut postponed);
        for pkg_dir in pkg_dirs {
            add_pkg(
                &mut state,
                &mut root,
                &mut done,
                &mut postponed,
                &pkg_dir,
                priority_counter,
            )?;
            priority_counter += 1;
        }
    }
    Ok(root)
}

/// Parse the `derivations` attribute: groups of
/// `<active> <priority> <n> <path>…`.
pub fn parse_derivations(s: &str) -> Result<Vec<Package>, Error> {
    let bad = |what: &str| Error::new(format!("invalid 'derivations' attribute: {what}"));
    let mut it = s.split([' ', '\t', '\n', '\r']).filter(|t| !t.is_empty());
    let mut pkgs = Vec::new();
    while let Some(active) = it.next() {
        let active = active != "false";
        let priority = it
            .next()
            .and_then(parse_stoi)
            .ok_or_else(|| bad("bad priority"))?;
        let n = it
            .next()
            .and_then(|t| t.parse::<usize>().ok())
            .ok_or_else(|| bad("bad output count"))?;
        for _ in 0..n {
            let path = it.next().ok_or_else(|| bad("missing output path"))?;
            pkgs.push(Package {
                path: path.into(),
                active,
                priority,
            });
        }
    }
    Ok(pkgs)
}

/// `std::stoi`: leading whitespace, an optional sign, digits; trailing
/// garbage ignored.
fn parse_stoi(t: &str) -> Option<i32> {
    let t = t.trim_start();
    let (neg, rest) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let digits: &str = &rest[..rest.bytes().take_while(u8::is_ascii_digit).count()];
    if digits.is_empty() {
        return None;
    }
    let v: i64 = digits.parse().ok()?;
    i32::try_from(if neg { -v } else { v }).ok()
}

/// Write a profile tree to `out` (`RestoreSink` + `copyRecursive`).
pub fn write_tree(out: &Path, root: &BTreeMap<OsString, Node>) -> Result<(), Error> {
    std::fs::create_dir(out)
        .map_err(|e| Error::io(format!("creating directory {}", hl_path(out)), &e))?;
    write_children(out, root)
}

fn write_children(dir: &Path, children: &BTreeMap<OsString, Node>) -> Result<(), Error> {
    for (name, node) in children {
        let p = dir.join(name);
        match node {
            Node::Directory(sub) => {
                std::fs::create_dir(&p)
                    .map_err(|e| Error::io(format!("creating directory {}", hl_path(&p)), &e))?;
                write_children(&p, sub)?;
            }
            Node::Symlink(target) => {
                std::os::unix::fs::symlink(target, &p)
                    .map_err(|e| Error::io(format!("creating symlink {}", hl_path(&p)), &e))?;
            }
        }
    }
    Ok(())
}

/// The builtin.
pub fn run(attrs: &Attrs) -> Result<(), Error> {
    let out = attrs
        .output("out")
        .ok_or_else(|| Error::new("'builtin:buildenv' requires an 'out' output".to_owned()))?;
    let pkgs = parse_derivations(&attrs.require("derivations")?)?;
    let profile = build_profile(pkgs)?;
    write_tree(&out, &profile)?;
    let manifest = attrs.require("manifest")?;
    let link = out.join("manifest.nix");
    std::os::unix::fs::symlink(&manifest, &link)
        .map_err(|e| Error::io(format!("creating symlink {}", hl_path(&link)), &e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivations_attr() {
        let p = parse_derivations("true 5 2 /a /b\nfalse -3 1 /c").unwrap();
        assert_eq!(
            p,
            vec![
                Package {
                    path: "/a".into(),
                    active: true,
                    priority: 5
                },
                Package {
                    path: "/b".into(),
                    active: true,
                    priority: 5
                },
                Package {
                    path: "/c".into(),
                    active: false,
                    priority: -3
                },
            ]
        );
        assert!(parse_derivations("true x 1 /a").is_err());
        assert!(parse_derivations("true 5 2 /a").is_err());
        assert_eq!(parse_derivations("").unwrap(), vec![]);
        assert_eq!(parse_stoi("12abc"), Some(12));
    }
}
