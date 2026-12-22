//! `dump_path` against `nix-store --dump` and against the writer.

#![allow(clippy::unwrap_used)]
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

use ekabuild_nar::{NarError, copy_nar, dump_path};
use proptest::prelude::*;

mod common;
use common::{Tree, to_nar, tree};

fn dump(path: &Path) -> Result<Vec<u8>, NarError> {
    dump_path(path, Vec::new())
}

/// `nix-store --dump` of `path` (read-only), or `None` if `nix-store` is
/// not on `PATH`.
fn nix_dump(path: &Path) -> Option<Vec<u8>> {
    let out = match Command::new("nix-store").arg("--dump").arg(path).output() {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("nix-store not found; skipping comparison");
            return None;
        }
        Err(e) => panic!("running nix-store: {e}"),
    };
    assert!(
        out.status.success(),
        "nix-store --dump {}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    Some(out.stdout)
}

fn write_file(path: &Path, contents: &[u8], mode: u32) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn sample_tree(root: &Path) {
    fs::create_dir(root).unwrap();
    write_file(&root.join("plain"), b"hello\n", 0o644);
    write_file(&root.join("exec"), b"#!/bin/sh\n", 0o755);
    write_file(&root.join("owner-x-only"), b"x", 0o500);
    write_file(&root.join("group-other-x"), b"x", 0o655);
    write_file(&root.join("empty"), b"", 0o444);
    let big: Vec<u8> = (0..(1 << 20) + 3).map(|i| (i * 7 % 251) as u8).collect();
    write_file(&root.join("big"), &big, 0o644);
    fs::create_dir(root.join("emptydir")).unwrap();
    let sub = root.join("sub");
    fs::create_dir(&sub).unwrap();
    for name in [
        &b"B"[..],
        b"a",
        b"a-b",
        b"a.b",
        b"ab",
        b"\xff\xfe",
        b"\x01",
        b"~",
    ] {
        write_file(&sub.join(OsStr::from_bytes(name)), name, 0o644);
    }
    symlink("../plain", sub.join("rel-link")).unwrap();
    symlink("/nonexistent/absolute", root.join("dangling")).unwrap();
    symlink(OsStr::from_bytes(b"non-utf8-\xff"), root.join("odd-link")).unwrap();
    symlink("sub", root.join("dir-link")).unwrap();
    let deep = root.join("d1/d2/d3");
    fs::create_dir_all(&deep).unwrap();
    write_file(&deep.join("leaf"), b"leaf", 0o700);
}

#[test]
fn matches_nix_store_dump() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    sample_tree(&root);
    let ours = dump(&root).unwrap();
    // Our own parser accepts it and it round-trips.
    assert_eq!(copy_nar(&ours[..], Vec::new()).unwrap(), ours);
    if let Some(theirs) = nix_dump(&root) {
        assert_eq!(ours, theirs);
    }
    for top in [
        "plain", "exec", "empty", "big", "emptydir", "dangling", "dir-link", "sub",
    ] {
        let p = root.join(top);
        let ours = dump(&p).unwrap();
        if let Some(theirs) = nix_dump(&p) {
            assert_eq!(ours, theirs, "{top}");
        }
    }
}

#[test]
fn top_level_symlink_is_not_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("target");
    fs::write(&target, b"data").unwrap();
    let link = tmp.path().join("link");
    symlink(&target, &link).unwrap();
    let mut w = ekabuild_nar::NarWriter::new(Vec::new()).unwrap();
    w.symlink(target.as_os_str().as_bytes()).unwrap();
    assert_eq!(dump(&link).unwrap(), w.finish().unwrap());
}

#[test]
fn unsupported_file_types_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    assert!(matches!(dump(&sock), Err(NarError::UnsupportedFileType(_))));
    // Also when nested.
    assert!(matches!(
        dump(tmp.path()),
        Err(NarError::UnsupportedFileType(_))
    ));
}

#[test]
fn missing_path_is_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(matches!(
        dump(&tmp.path().join("nope")),
        Err(NarError::Dump { .. })
    ));
}

#[test]
fn depth_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let mut p = tmp.path().join("r");
    for _ in 0..63 {
        p.push("a");
    }
    fs::create_dir_all(&p).unwrap();
    // Innermost node at depth 63: fine.
    assert!(dump(&tmp.path().join("r")).is_ok());
    p.push("a");
    fs::create_dir(&p).unwrap();
    assert!(matches!(
        dump(&tmp.path().join("r")),
        Err(NarError::DumpTooDeep(_))
    ));
}

fn materialise(path: &Path, t: &Tree) {
    match t {
        Tree::File {
            executable,
            contents,
        } => write_file(path, contents, if *executable { 0o755 } else { 0o644 }),
        Tree::Symlink(target) => symlink(OsStr::from_bytes(target), path).unwrap(),
        Tree::Dir(entries) => {
            fs::create_dir(path).unwrap();
            for (name, child) in entries {
                materialise(&path.join(OsStr::from_bytes(name)), child);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn dump_matches_writer(t in tree()) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        materialise(&root, &t);
        prop_assert_eq!(dump(&root).unwrap(), to_nar(&t));
    }
}
