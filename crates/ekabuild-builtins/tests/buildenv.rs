//! `builtin:buildenv` on temp trees, against upstream's semantics
//! (`nix:src/libstore/builtins/buildenv.cc`) and the expectations of
//! `nix:tests/functional/user-envs.sh` (priorities, `--set-flag active`).

#![allow(clippy::unwrap_used)]

mod common;

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use common::{env, run, strip_ansi};

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    /// A package directory with `files` (relative path -> contents).
    fn pkg(&self, name: &str, files: &[&str]) -> PathBuf {
        let p = self.root().join(name);
        std::fs::create_dir_all(&p).unwrap();
        for f in files {
            let fp = p.join(f);
            std::fs::create_dir_all(fp.parent().unwrap()).unwrap();
            std::fs::write(&fp, format!("{name}:{f}")).unwrap();
        }
        p
    }

    fn manifest(&self) -> PathBuf {
        let m = self.root().join("manifest-src.nix");
        std::fs::write(&m, "[ ]").unwrap();
        m
    }

    /// Run the binary with the `derivations` attribute.
    fn build(&self, derivations: &str) -> (PathBuf, common::Run) {
        let out = self.root().join("out");
        let _ = std::fs::remove_dir_all(&out);
        let m = self.manifest();
        let r = run(
            "buildenv",
            &[],
            &env(&[
                ("out", out.to_str().unwrap()),
                ("derivations", derivations),
                ("manifest", m.to_str().unwrap()),
            ]),
            self.root(),
        );
        (out, r)
    }
}

fn link(p: &Path) -> PathBuf {
    std::fs::read_link(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn is_real_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).unwrap().is_dir()
}

#[test]
fn single_package_links_top_level_entries() {
    let f = Fixture::new();
    let a = f.pkg("a", &["bin/foo", "share/doc/x"]);
    let (out, r) = f.build(&format!("true 5 1 {}", a.display()));
    assert!(r.ok(), "{}", r.stderr);
    // Not merged with anything: the directories themselves are linked.
    assert_eq!(link(&out.join("bin")), a.join("bin"));
    assert_eq!(link(&out.join("share")), a.join("share"));
    assert_eq!(
        link(&out.join("manifest.nix")),
        f.root().join("manifest-src.nix")
    );
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 3);
}

#[test]
fn directories_merge() {
    let f = Fixture::new();
    let a = f.pkg("a", &["bin/foo", "share/a/x"]);
    let b = f.pkg("b", &["bin/bar", "share/a/y", "lib/l"]);
    let (out, r) = f.build(&format!(
        "true 5 1 {} true 5 1 {}",
        a.display(),
        b.display()
    ));
    assert!(r.ok(), "{}", r.stderr);
    assert!(is_real_dir(&out.join("bin")));
    assert_eq!(link(&out.join("bin/foo")), a.join("bin/foo"));
    assert_eq!(link(&out.join("bin/bar")), b.join("bin/bar"));
    // A symlink to a directory is replaced by a real directory, recursively.
    assert!(is_real_dir(&out.join("share")));
    assert!(is_real_dir(&out.join("share/a")));
    assert_eq!(link(&out.join("share/a/x")), a.join("share/a/x"));
    assert_eq!(link(&out.join("share/a/y")), b.join("share/a/y"));
    assert_eq!(link(&out.join("lib")), b.join("lib"));
}

#[test]
fn same_priority_collision_is_an_error() {
    let f = Fixture::new();
    let a = f.pkg("a", &["bin/foo"]);
    let b = f.pkg("b", &["bin/foo"]);
    let (_, r) = f.build(&format!(
        "true 5 1 {} true 5 1 {}",
        b.display(),
        a.display()
    ));
    assert_eq!(r.code, Some(1));
    // Sorted by (priority, path): `a` is linked first.
    let expected = format!(
        "\x1b[31;1merror:\x1b[0m Unable to build profile. There is a conflict for the following files:\n\
         \n  \x1b[35;1m\"{}\"\x1b[0m\n  \x1b[35;1m\"{}\"\x1b[0m\n",
        a.join("bin/foo").display(),
        b.join("bin/foo").display()
    );
    assert_eq!(r.stderr, expected);
}

#[test]
fn lower_priority_number_wins_in_either_order() {
    // user-envs.sh: foo-0.1 (meta.priority = 10) installs next to foo-1.0
    // (priority 5) without a collision, and foo-1.0's files win.
    let f = Fixture::new();
    let new = f.pkg("foo-1.0", &["bin/foo"]);
    let old = f.pkg("foo-0.1", &["bin/foo"]);
    for d in [
        format!("true 5 1 {} true 10 1 {}", new.display(), old.display()),
        format!("true 10 1 {} true 5 1 {}", old.display(), new.display()),
    ] {
        let (out, r) = f.build(&d);
        assert!(r.ok(), "{}", r.stderr);
        assert_eq!(link(&out.join("bin/foo")), new.join("bin/foo"));
    }
    // `--set-flag priority 1 foo-0.1` flips it.
    let (out, r) = f.build(&format!(
        "true 5 1 {} true 1 1 {}",
        new.display(),
        old.display()
    ));
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(link(&out.join("bin/foo")), old.join("bin/foo"));
    // Negative priorities parse too.
    let (out, r) = f.build(&format!(
        "true 5 1 {} true -1 1 {}",
        new.display(),
        old.display()
    ));
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(link(&out.join("bin/foo")), old.join("bin/foo"));
}

#[test]
fn inactive_packages_are_skipped() {
    // user-envs.sh: `nix-env --set-flag active false foo` removes its files.
    let f = Fixture::new();
    let a = f.pkg("a", &["bin/foo"]);
    let b = f.pkg("b", &["bin/foo", "bin/bar"]);
    let (out, r) = f.build(&format!(
        "false 5 1 {} true 5 1 {}",
        a.display(),
        b.display()
    ));
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(link(&out.join("bin")), b.join("bin"));
}

#[test]
fn multiple_outputs_share_the_entry() {
    let f = Fixture::new();
    let out1 = f.pkg("p-bin", &["bin/p"]);
    let out2 = f.pkg("p-man", &["share/man/p.1"]);
    let (out, r) = f.build(&format!("true 5 2 {} {}", out1.display(), out2.display()));
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(link(&out.join("bin")), out1.join("bin"));
    assert_eq!(link(&out.join("share")), out2.join("share"));
}

#[test]
fn propagated_packages_have_lower_priority() {
    let f = Fixture::new();
    let c = f.pkg("c", &["bin/c", "bin/shared"]);
    let d = f.pkg("d", &["bin/d"]);
    let a = f.pkg("a", &["bin/a", "bin/shared"]);
    std::fs::create_dir_all(a.join("nix-support")).unwrap();
    std::fs::write(
        a.join("nix-support/propagated-user-env-packages"),
        format!("{}\n", c.display()),
    )
    .unwrap();
    // c propagates d in the next round; a is already done.
    std::fs::create_dir_all(c.join("nix-support")).unwrap();
    std::fs::write(
        c.join("nix-support/propagated-user-env-packages"),
        format!("{} {}", d.display(), a.display()),
    )
    .unwrap();
    let (out, r) = f.build(&format!("true 5 1 {}", a.display()));
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(link(&out.join("bin/a")), a.join("bin/a"));
    assert_eq!(link(&out.join("bin/c")), c.join("bin/c"));
    assert_eq!(link(&out.join("bin/d")), d.join("bin/d"));
    // Priority 5 beats the propagated package's 1000.
    assert_eq!(link(&out.join("bin/shared")), a.join("bin/shared"));
    // nix-support itself is never linked.
    assert!(!out.join("nix-support").exists());
}

#[test]
fn propagated_packages_collide_with_each_other_by_counter() {
    // Two propagated packages get 1000 and 1001: no conflict, the first
    // (in path order) wins.
    let f = Fixture::new();
    let x = f.pkg("x", &["bin/same"]);
    let y = f.pkg("y", &["bin/same"]);
    let a = f.pkg("a", &["bin/a"]);
    std::fs::create_dir_all(a.join("nix-support")).unwrap();
    std::fs::write(
        a.join("nix-support/propagated-user-env-packages"),
        format!("{} {}", y.display(), x.display()),
    )
    .unwrap();
    let (out, r) = f.build(&format!("true 5 1 {}", a.display()));
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(link(&out.join("bin/same")), x.join("bin/same"));
}

#[test]
fn special_and_hidden_files_are_skipped() {
    let f = Fixture::new();
    let a = f.pkg(
        "a",
        &[
            ".hidden",
            "propagated-build-inputs",
            "perllocal.pod",
            "log",
            "manifest.nix",
            "manifest.json",
            "share/info/dir",
            "share/info/a.info",
            "share/dir",
            "nix-support/setup-hook",
        ],
    );
    let b = f.pkg("b", &["share/info/b.info"]);
    let (out, r) = f.build(&format!(
        "true 5 1 {} true 6 1 {}",
        a.display(),
        b.display()
    ));
    assert!(r.ok(), "{}", r.stderr);
    let mut names: Vec<_> = std::fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["manifest.nix", "share"]);
    // `dir` is only special inside a directory named `info`.
    assert_eq!(link(&out.join("share/dir")), a.join("share/dir"));
    assert!(!out.join("share/info/dir").exists());
    assert_eq!(
        link(&out.join("share/info/a.info")),
        a.join("share/info/a.info")
    );
    // manifest.nix is the attribute, not the package's file.
    assert_eq!(
        link(&out.join("manifest.nix")),
        f.root().join("manifest-src.nix")
    );
}

#[test]
fn file_against_directory_collisions() {
    let f = Fixture::new();
    // A directory merged into a real directory, then a file at that name.
    let a = f.pkg("a", &["share/x/1"]);
    let b = f.pkg("b", &["share/x/2"]);
    let c = f.pkg("c", &["share/x"]);
    let (_, r) = f.build(&format!(
        "true 5 1 {} true 5 1 {} true 5 1 {}",
        a.display(),
        b.display(),
        c.display()
    ));
    assert_eq!(r.code, Some(1));
    assert_eq!(
        r.plain_stderr(),
        format!(
            "error: collision between non-directory \"{}\" and directory '/share/x'\n",
            c.join("share/x").display()
        )
    );

    // A directory where a file symlink exists.
    let d = f.pkg("d", &["share/y"]);
    let e = f.pkg("e", &["share/y/z"]);
    let (_, r) = f.build(&format!(
        "true 5 1 {} true 5 1 {}",
        d.display(),
        e.display()
    ));
    assert_eq!(r.code, Some(1));
    assert_eq!(
        r.plain_stderr(),
        format!(
            "error: collision between \"{}\" and non-directory \"{}\"\n",
            e.join("share/y").display(),
            d.join("share/y").display()
        )
    );

    // A directory merged into a file symlink of a *different* priority
    // still collides: priorities are only compared between non-directories.
    let g = f.pkg("g", &["share/w/1"]);
    let h = f.pkg("h", &["share/w"]);
    let (_, r) = f.build(&format!(
        "true 7 1 {} true 5 1 {}",
        g.display(),
        h.display()
    ));
    assert_eq!(r.code, Some(1));
    assert_eq!(
        r.plain_stderr(),
        format!(
            "error: collision between \"{}\" and non-directory \"{}\"\n",
            g.join("share/w").display(),
            h.join("share/w").display()
        )
    );
}

#[test]
fn merge_through_symlinked_directories_resolves_targets() {
    // A package whose directory is itself a symlink to another directory:
    // when merging, the *resolved* target's entries are linked.
    let f = Fixture::new();
    let real = f.pkg("real", &["share/r"]);
    let a = f.root().join("a");
    std::fs::create_dir_all(&a).unwrap();
    symlink(real.join("share"), a.join("share")).unwrap();
    let b = f.pkg("b", &["share/b"]);
    let (out, r) = f.build(&format!(
        "true 5 1 {} true 5 1 {}",
        a.display(),
        b.display()
    ));
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(link(&out.join("share/r")), real.join("share/r"));
    assert_eq!(link(&out.join("share/b")), b.join("share/b"));
}

#[test]
fn dangling_symlinks_and_non_directories_warn() {
    let f = Fixture::new();
    let a = f.pkg("a", &["bin/ok"]);
    symlink("/nonexistent/target", a.join("broken")).unwrap();
    let file_pkg = f.root().join("plainfile");
    std::fs::write(&file_pkg, "x").unwrap();
    let (out, r) = f.build(&format!(
        "true 5 1 {} true 5 1 {}",
        a.display(),
        file_pkg.display()
    ));
    assert!(r.ok(), "{}", r.stderr);
    assert!(out.join("bin").exists());
    let lines: Vec<_> = r.stderr.lines().collect();
    assert_eq!(lines.len(), 2, "{}", r.stderr);
    // Warnings come through upstream's JSON logger.
    for l in &lines {
        assert!(
            l.starts_with(
                "@nix {\"action\":\"msg\",\"level\":1,\"msg\":\"\\u001b[35;1mwarning:\\u001b[0m "
            ),
            "{l}"
        );
    }
    let text = strip_ansi(&r.stderr.replace("\\u001b", "\x1b"));
    assert!(
        text.contains("warning: skipping dangling symlink '/broken'"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "warning: not including \\\"{}\\\" in the user environment because it's not a directory",
            file_pkg.display()
        )),
        "{text}"
    );
}

#[test]
fn duplicate_paths_are_linked_once() {
    let f = Fixture::new();
    let a = f.pkg("a", &["bin/foo"]);
    let (out, r) = f.build(&format!(
        "true 5 1 {} true 5 1 {}",
        a.display(),
        a.display()
    ));
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(link(&out.join("bin")), a.join("bin"));
}

#[test]
fn missing_attributes() {
    let f = Fixture::new();
    let out = f.root().join("out");
    let r = run(
        "buildenv",
        &[],
        &env(&[("out", out.to_str().unwrap())]),
        f.root(),
    );
    assert_eq!(r.code, Some(1));
    assert_eq!(r.plain_stderr(), "error: attribute 'derivations' missing\n");
    let r = run(
        "builtin:buildenv",
        &[],
        &env(&[("out", out.to_str().unwrap()), ("derivations", "")]),
        f.root(),
    );
    assert_eq!(r.plain_stderr(), "error: attribute 'manifest' missing\n");
}

#[test]
fn library_build_profile_matches_binary() {
    use ekabuild_builtins::buildenv::{Node, Package, build_profile};
    let f = Fixture::new();
    let a = f.pkg("a", &["bin/x"]);
    let b = f.pkg("b", &["bin/y"]);
    let tree = build_profile(vec![
        Package {
            path: b.clone(),
            active: true,
            priority: 5,
        },
        Package {
            path: a.clone(),
            active: true,
            priority: 5,
        },
    ])
    .unwrap();
    let Some(Node::Directory(bin)) = tree.get(std::ffi::OsStr::new("bin")) else {
        panic!("bin is not a directory: {tree:?}");
    };
    assert_eq!(
        bin.get(std::ffi::OsStr::new("x")),
        Some(&Node::Symlink(a.join("bin/x")))
    );
    assert_eq!(
        bin.get(std::ffi::OsStr::new("y")),
        Some(&Node::Symlink(b.join("bin/y")))
    );
}

#[test]
fn unknown_builtin() {
    let f = Fixture::new();
    let r = run("nope", &[], &env(&[]), f.root());
    assert_eq!(r.code, Some(1));
    assert_eq!(
        r.plain_stderr(),
        "error: unsupported builtin builder 'nope'\n"
    );
}
