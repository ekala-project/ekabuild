//! `builtin:unpack-channel` with tarballs generated in-test
//! (`nix:src/libstore/builtins/unpack-channel.cc`, `nix:tests/functional/nix-channel.sh`).

#![allow(clippy::unwrap_used)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{Member, env, run, tar};

struct Fx {
    dir: tempfile::TempDir,
}

impl Drop for Fx {
    /// Unpacked trees may be read-only (`0500`): make them writable so
    /// that the temp dir can be removed (concern 116).
    fn drop(&mut self) {
        fn writable(p: &Path) {
            let Ok(m) = std::fs::symlink_metadata(p) else {
                return;
            };
            if m.is_dir() {
                let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
                for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
                    writable(&e.path());
                }
            }
        }
        writable(self.dir.path());
    }
}

impl Fx {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn out(&self) -> PathBuf {
        self.root().join("out")
    }

    fn unpack(&self, tarball: &[u8], channel: &str) -> common::Run {
        let src = self.root().join("nixexprs.tar");
        std::fs::write(&src, tarball).unwrap();
        let out = self.out();
        let _ = std::fs::remove_dir_all(&out);
        run(
            "unpack-channel",
            &[],
            &env(&[
                ("out", out.to_str().unwrap()),
                ("src", src.to_str().unwrap()),
                ("channelName", channel),
                ("name", "channel"),
            ]),
            self.root(),
        )
    }
}

fn channel_tar() -> Vec<u8> {
    tar(&[
        Member::Dir("nixexprs/"),
        Member::File("nixexprs/default.nix", b"import ./dependencies.nix", 0o644),
        Member::File("nixexprs/builder.sh", b"#!/bin/sh\n", 0o755),
        Member::Symlink("nixexprs/link.nix", "default.nix"),
        Member::Hardlink("nixexprs/hard.nix", "nixexprs/default.nix"),
        // A parent created implicitly.
        Member::File("nixexprs/a/b/c.nix", b"{}", 0o644),
    ])
}

fn check_channel(out: &Path, name: &str) {
    let c = out.join(name);
    assert_eq!(std::fs::read_dir(out).unwrap().count(), 1);
    assert_eq!(
        std::fs::read(c.join("default.nix")).unwrap(),
        b"import ./dependencies.nix"
    );
    let exe = std::fs::metadata(c.join("builder.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_ne!(exe & 0o100, 0);
    let plain = std::fs::metadata(c.join("default.nix"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(plain & 0o111, 0);
    assert_eq!(
        std::fs::read_link(c.join("link.nix")).unwrap(),
        Path::new("default.nix")
    );
    assert_eq!(
        std::fs::read(c.join("hard.nix")).unwrap(),
        b"import ./dependencies.nix"
    );
    assert_eq!(std::fs::read(c.join("a/b/c.nix")).unwrap(), b"{}");
}

#[test]
fn uncompressed_and_every_compression() {
    let fx = Fx::new();
    let t = channel_tar();
    for (what, data) in [
        ("none", t.clone()),
        ("gzip", common::gzip(&t)),
        ("bzip2", common::bzip2(&t)),
        ("xz", common::xz(&t)),
    ] {
        let r = fx.unpack(&data, "foo");
        assert!(r.ok(), "{what}: {}", r.stderr);
        check_channel(&fx.out(), "foo");
    }
}

#[test]
fn rename_to_same_name_is_a_noop() {
    let fx = Fx::new();
    let r = fx.unpack(&channel_tar(), "nixexprs");
    assert!(r.ok(), "{}", r.stderr);
    check_channel(&fx.out(), "nixexprs");
}

#[test]
fn single_file_is_renamed_too() {
    let fx = Fx::new();
    let r = fx.unpack(&tar(&[Member::File("only.nix", b"1", 0o644)]), "chan");
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(std::fs::read(fx.out().join("chan")).unwrap(), b"1");
}

#[test]
fn empty_and_multiple_entries() {
    let fx = Fx::new();
    let src = fx.root().join("nixexprs.tar");
    let r = fx.unpack(&tar(&[]), "foo");
    assert_eq!(r.code, Some(1));
    assert_eq!(
        r.plain_stderr(),
        format!("error: channel tarball '{}' is empty\n", src.display())
    );
    let r = fx.unpack(
        &tar(&[Member::Dir("a/"), Member::File("b", b"", 0o644)]),
        "foo",
    );
    assert_eq!(r.code, Some(1));
    assert_eq!(
        r.plain_stderr(),
        format!(
            "error: channel tarball '{}' contains more than one file\n",
            src.display()
        )
    );
}

#[test]
fn channel_name_with_separator() {
    let fx = Fx::new();
    let r = fx.unpack(&channel_tar(), "a/b");
    assert_eq!(r.code, Some(1));
    assert_eq!(
        r.plain_stderr(),
        "error: channelName is not allowed to contain filesystem separators, got a/b\n"
    );
}

#[test]
fn missing_attributes() {
    let fx = Fx::new();
    let r = run(
        "unpack-channel",
        &[],
        &env(&[("out", fx.out().to_str().unwrap()), ("src", "/x")]),
        fx.root(),
    );
    assert_eq!(r.plain_stderr(), "error: attribute 'channelName' missing\n");
}

#[test]
fn absolute_paths_are_made_relative() {
    let fx = Fx::new();
    let r = fx.unpack(
        &tar(&[Member::Dir("/abs/"), Member::File("/abs/f", b"x", 0o644)]),
        "c",
    );
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(std::fs::read(fx.out().join("c/f")).unwrap(), b"x");
}

#[test]
fn dotdot_is_refused() {
    let fx = Fx::new();
    let r = fx.unpack(&tar(&[Member::File("x/../../escape", b"x", 0o644)]), "c");
    assert_eq!(r.code, Some(1));
    assert_eq!(
        r.plain_stderr(),
        "error: failed to extract archive (Path contains '..')\n"
    );
    assert!(!fx.root().join("escape").exists());
}

#[test]
fn extracting_through_a_symlink_is_refused() {
    let fx = Fx::new();
    let outside = fx.root().join("outside");
    std::fs::create_dir(&outside).unwrap();
    let r = fx.unpack(
        &tar(&[
            Member::Dir("d/"),
            Member::Symlink("d/evil", outside.to_str().unwrap()),
            Member::File("d/evil/pwned", b"x", 0o644),
        ]),
        "c",
    );
    assert_eq!(r.code, Some(1));
    assert!(
        r.plain_stderr().contains("Cannot extract through symlink"),
        "{}",
        r.stderr
    );
    assert!(!outside.join("pwned").exists());
}

#[test]
fn gnu_long_names_and_pax_paths() {
    let fx = Fx::new();
    let long = format!("chan/{}/file.nix", "d".repeat(150));
    let pax = format!("chan/{}.nix", "p".repeat(120));
    let r = fx.unpack(
        &tar(&[
            Member::Dir("chan/"),
            Member::GnuLong(Box::new(Member::File(&long, b"long", 0o644))),
            Member::PaxPath(Box::new(Member::File(&pax, b"pax", 0o644))),
        ]),
        "chan",
    );
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(std::fs::read(fx.out().join(&long)).unwrap(), b"long");
    assert_eq!(std::fs::read(fx.out().join(&pax)).unwrap(), b"pax");
}

#[test]
fn later_members_replace_earlier_ones() {
    let fx = Fx::new();
    let r = fx.unpack(
        &tar(&[
            Member::Dir("c/"),
            Member::File("c/f", b"first", 0o644),
            Member::File("c/f", b"second", 0o644),
            Member::Symlink("c/l", "a"),
            Member::Symlink("c/l", "b"),
        ]),
        "c",
    );
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(std::fs::read(fx.out().join("c/f")).unwrap(), b"second");
    assert_eq!(
        std::fs::read_link(fx.out().join("c/l")).unwrap(),
        Path::new("b")
    );
}

#[test]
fn unreadable_directories_get_rx() {
    let fx = Fx::new();
    let mut t = tar(&[Member::File("c/f", b"x", 0o644)]);
    // Prepend a directory header with mode 0000.
    let mut d = common::header(b"c/", b'5', 0, 0, b"");
    d[100..108].copy_from_slice(b"0000000\0");
    let sum: u32 = d
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u32::from(b)
            }
        })
        .sum();
    d[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut all = d.to_vec();
    all.append(&mut t);
    let r = fx.unpack(&all, "c");
    assert!(r.ok(), "{}", r.stderr);
    let mode = std::fs::metadata(fx.out().join("c"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o500, 0o500);
    assert_eq!(std::fs::read(fx.out().join("c/f")).unwrap(), b"x");
}

#[test]
fn corrupt_and_missing_tarballs() {
    let fx = Fx::new();
    let mut t = channel_tar();
    t[148] ^= 0x01; // checksum
    let r = fx.unpack(&t, "c");
    assert_eq!(r.code, Some(1));
    assert!(r.plain_stderr().contains("checksum"), "{}", r.stderr);

    let r = run(
        "unpack-channel",
        &[],
        &env(&[
            ("out", fx.out().to_str().unwrap()),
            ("src", "/does/not/exist.tar.xz"),
            ("channelName", "c"),
        ]),
        fx.root(),
    );
    assert_eq!(r.code, Some(1));
    assert!(
        r.plain_stderr()
            .starts_with("error: failed to open archive"),
        "{}",
        r.stderr
    );
}

#[test]
fn reader_reports_members() {
    use ekabuild_builtins::tar::{Kind, TarReader};
    let t = channel_tar();
    let mut r = TarReader::new(&t[..]);
    let mut names = vec![];
    while let Some(h) = r.next_header().unwrap() {
        names.push((String::from_utf8(h.path).unwrap(), h.kind));
    }
    assert_eq!(names.len(), 6);
    assert_eq!(names[0], ("nixexprs/".to_owned(), Kind::Directory));
    assert_eq!(
        names[3],
        (
            "nixexprs/link.nix".to_owned(),
            Kind::Symlink(b"default.nix".to_vec())
        )
    );
}
