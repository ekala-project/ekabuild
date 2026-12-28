//! Root discovery against fake state and proc trees.

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use common::{MockStore, full, sp};
use ekabuild_core::StoreDir;
use ekabuild_gc::roots::find_runtime_roots_unchecked;
use ekabuild_gc::{CENSORED, GcLayout, Roots, RuntimeRoots};

fn layout(state: &Path) -> GcLayout {
    let mut l = GcLayout::new(StoreDir::default(), state);
    l.runtime_roots = RuntimeRoots::Disabled;
    l
}

fn labels(roots: &Roots, p: &ekabuild_core::StorePath) -> Vec<String> {
    roots
        .get(p)
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default()
}

#[test]
fn gcroots_and_profiles_walk() {
    let t = tempfile::tempdir().expect("tempdir");
    let state = t.path().join("state");
    let l = layout(&state);
    let store = MockStore::new();
    let (a, b, c, d, e, f, g) = (
        sp(1, "a"),
        sp(2, "b"),
        sp(3, "c"),
        sp(4, "d"),
        sp(5, "e"),
        sp(6, "f"),
        sp(7, "g"),
    );
    for p in [&a, &b, &c, &d, &e, &f] {
        store.add(p, &[], 1);
    }
    let gcroots = l.gcroots_dir();
    let auto = l.auto_roots_dir();
    fs::create_dir_all(gcroots.join("per-user/u")).expect("mkdir");
    fs::create_dir_all(&auto).expect("mkdir");
    fs::create_dir_all(l.profiles_dir()).expect("mkdir");

    // Direct root to a subpath: counts for its store path.
    symlink(format!("{}/bin/sh", full(&a)), gcroots.join("direct")).expect("symlink");
    // Nested directory.
    symlink(full(&b), gcroots.join("per-user/u/b")).expect("symlink");
    // Invalid target: skipped.
    symlink(full(&g), gcroots.join("invalid")).expect("symlink");
    // Indirect root via gcroots/auto, with a relative user link target.
    let home = t.path().join("home");
    fs::create_dir_all(&home).expect("mkdir");
    symlink(full(&c), home.join("result")).expect("symlink");
    symlink("../../../home/result", auto.join("rel")).expect("symlink");
    // Stale auto link: removed. Stale non-auto indirect link: kept.
    symlink(t.path().join("gone"), auto.join("stale")).expect("symlink");
    symlink(t.path().join("gone"), gcroots.join("stale-kept")).expect("symlink");
    // Indirect to a non-symlink: ignored.
    fs::write(home.join("file"), b"x").expect("write");
    symlink(home.join("file"), gcroots.join("to-file")).expect("symlink");
    // Symlink loop: one hop, not followed further, no error.
    symlink(home.join("loop2"), home.join("loop1")).expect("symlink");
    symlink(home.join("loop1"), home.join("loop2")).expect("symlink");
    symlink(home.join("loop1"), gcroots.join("loop")).expect("symlink");
    // Symlink to a directory is not followed.
    let other = t.path().join("otherdir");
    fs::create_dir_all(&other).expect("mkdir");
    symlink(full(&f), other.join("hidden-root")).expect("symlink");
    symlink(&other, gcroots.join("dirlink")).expect("symlink");
    // Regular file named after a store path.
    fs::write(gcroots.join(d.to_string()), b"").expect("write");
    // Profiles.
    symlink(full(&e), l.profiles_dir().join("system-1-link")).expect("symlink");

    let mut roots = Roots::new();
    l.find_roots_no_temp(&store, true, &mut roots)
        .expect("roots");

    assert_eq!(
        labels(&roots, &a),
        vec![gcroots.join("direct").display().to_string()]
    );
    assert_eq!(
        labels(&roots, &b),
        vec![gcroots.join("per-user/u/b").display().to_string()]
    );
    // Indirect roots are labelled with the user's link, not the auto link.
    assert_eq!(
        labels(&roots, &c),
        vec![home.join("result").display().to_string()]
    );
    assert_eq!(
        labels(&roots, &d),
        vec![gcroots.join(d.to_string()).display().to_string()]
    );
    assert_eq!(
        labels(&roots, &e),
        vec![l.profiles_dir().join("system-1-link").display().to_string()]
    );
    assert!(!roots.contains_key(&f), "symlinked dirs are not followed");
    assert!(!roots.contains_key(&g), "invalid roots are skipped");
    assert_eq!(roots.len(), 5);
    assert!(
        fs::symlink_metadata(auto.join("stale")).is_err(),
        "stale auto link removed"
    );
    assert!(fs::symlink_metadata(gcroots.join("stale-kept")).is_ok());
    assert!(fs::symlink_metadata(auto.join("rel")).is_ok());
}

#[test]
fn dangling_user_link_keeps_auto_entry() {
    // `result` exists as a dangling symlink: the auto link is not stale,
    // and the root is skipped as invalid.
    let t = tempfile::tempdir().expect("tempdir");
    let l = layout(&t.path().join("state"));
    let store = MockStore::new();
    fs::create_dir_all(l.auto_roots_dir()).expect("mkdir");
    let result = t.path().join("result");
    symlink(full(&sp(9, "gone")), &result).expect("symlink");
    let link = l.add_indirect_root(&result).expect("indirect");
    assert_eq!(fs::read_link(&link).expect("readlink"), result);
    let mut roots = Roots::new();
    l.find_roots_no_temp(&store, false, &mut roots)
        .expect("roots");
    assert!(roots.is_empty());
    assert!(fs::symlink_metadata(&link).is_ok());
    // Re-adding replaces atomically.
    assert_eq!(l.add_indirect_root(&result).expect("again"), link);
}

#[test]
fn missing_state_dirs_are_fine() {
    let t = tempfile::tempdir().expect("tempdir");
    let l = layout(&t.path().join("nope"));
    let mut roots = Roots::new();
    l.find_roots_no_temp(&MockStore::new(), true, &mut roots)
        .expect("roots");
    assert!(roots.is_empty());
}

#[test]
fn unreadable_directory_is_skipped() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().expect("tempdir");
    let l = layout(&t.path().join("state"));
    let store = MockStore::new();
    let a = sp(1, "a");
    store.add(&a, &[], 1);
    let locked = l.gcroots_dir().join("locked");
    fs::create_dir_all(&locked).expect("mkdir");
    symlink(full(&a), locked.join("r")).expect("symlink");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod");
    if fs::read_dir(&locked).is_ok() {
        // Running with CAP_DAC_OVERRIDE; nothing to test.
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).expect("chmod");
        return;
    }
    let mut roots = Roots::new();
    let r = l.find_roots_no_temp(&store, true, &mut roots);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).expect("chmod");
    r.expect("EACCES is a permanent failure and is skipped");
    assert!(roots.is_empty());
}

fn fake_proc(proc_dir: &Path) {
    let sd = "/nix/store";
    let a = sp(1, "bash");
    let p = proc_dir.join("123");
    fs::create_dir_all(p.join("fd")).expect("mkdir");
    symlink(format!("{sd}/{a}/bin/bash"), p.join("exe")).expect("symlink");
    symlink(format!("{sd}/{}", sp(2, "cwd")), p.join("cwd")).expect("symlink");
    symlink(format!("{sd}/{}/lib/x.so", sp(3, "fd")), p.join("fd/3")).expect("symlink");
    symlink("pipe:[1234]", p.join("fd/4")).expect("symlink");
    symlink("/dev/null", p.join("fd/0")).expect("symlink");
    fs::write(
        p.join("maps"),
        format!(
            "7f00-7f01 r-xp 00000000 fd:01 1 {sd}/{m}/lib/libm.so\n\
             7f01-7f02 r-xp 00000000 fd:01 2 {sd}/{dl}/lib/libdel.so (deleted)\n\
             7f02-7f03 rw-p 00000000 00:00 0 [heap]\n",
            m = sp(4, "maps"),
            dl = sp(5, "deleted"),
        ),
    )
    .expect("write");
    fs::write(
        p.join("environ"),
        format!("PATH={sd}/{}/bin:/usr/bin\0HOME=/root\0", sp(6, "env")),
    )
    .expect("write");
    // A process that vanished halfway: only exe, no fd dir.
    let q = proc_dir.join("456");
    fs::create_dir_all(&q).expect("mkdir");
    symlink(format!("{sd}/{}", sp(7, "gone")), q.join("exe")).expect("symlink");
    // Not a pid.
    fs::create_dir_all(proc_dir.join("self")).expect("mkdir");
    symlink(format!("{sd}/{}", sp(8, "self")), proc_dir.join("self/exe")).expect("symlink");
    // Kernel helpers.
    fs::create_dir_all(proc_dir.join("sys/kernel")).expect("mkdir");
    fs::write(
        proc_dir.join("sys/kernel/modprobe"),
        format!("{sd}/{}/bin/modprobe\n", sp(9, "kmod")),
    )
    .expect("write");
    // Bare store path plus newline: a bad store path, ignored as upstream.
    fs::write(
        proc_dir.join("sys/kernel/poweroff_cmd"),
        format!("{sd}/{}\n", sp(10, "poweroff")),
    )
    .expect("write");
}

#[test]
fn proc_runtime_roots() {
    let t = tempfile::tempdir().expect("tempdir");
    let proc_dir = t.path().join("proc");
    fake_proc(&proc_dir);
    let roots = find_runtime_roots_unchecked(&proc_dir, &StoreDir::default()).expect("scan");
    let got: std::collections::BTreeSet<&str> = roots.keys().map(|p| p.name()).collect();
    let want: std::collections::BTreeSet<&str> =
        ["bash", "cwd", "fd", "maps", "env", "gone", "kmod"]
            .into_iter()
            .collect();
    assert_eq!(got, want);
    let pd = proc_dir.display();
    assert_eq!(
        labels(&roots, &sp(1, "bash")),
        vec![format!("{pd}/123/exe")]
    );
    assert_eq!(labels(&roots, &sp(3, "fd")), vec![format!("{pd}/123/fd/3")]);
    assert_eq!(
        labels(&roots, &sp(4, "maps")),
        vec![format!("{pd}/123/maps")]
    );
    assert_eq!(
        labels(&roots, &sp(6, "env")),
        vec![format!("{pd}/123/environ")]
    );
    assert_eq!(
        labels(&roots, &sp(9, "kmod")),
        vec![format!("{pd}/sys/kernel/modprobe")]
    );

    // Through the layout: validity filtering and censoring.
    let store = MockStore::new();
    store.add(&sp(1, "bash"), &[], 1);
    store.add(&sp(6, "env"), &[], 1);
    let mut l = layout(&t.path().join("state"));
    l.runtime_roots = RuntimeRoots::Proc(proc_dir.clone());
    let mut censored = Roots::new();
    l.find_roots_no_temp(&store, true, &mut censored)
        .expect("roots");
    assert_eq!(censored.len(), 2);
    assert_eq!(labels(&censored, &sp(1, "bash")), vec![CENSORED.to_owned()]);
    let mut open = Roots::new();
    l.find_roots_no_temp(&store, false, &mut open)
        .expect("roots");
    assert_eq!(
        labels(&open, &sp(6, "env")),
        vec![format!("{pd}/123/environ")]
    );
}

#[test]
fn missing_proc_is_ignored() {
    let t = tempfile::tempdir().expect("tempdir");
    let roots =
        find_runtime_roots_unchecked(&t.path().join("none"), &StoreDir::default()).expect("ok");
    assert!(roots.is_empty());
}

#[test]
fn roots_daemon_client() {
    use std::io::Write;
    use std::os::unix::net::UnixListener;
    let t = tempfile::tempdir().expect("tempdir");
    let sock = t.path().join("roots.sock");
    let listener = UnixListener::bind(&sock).expect("bind");
    let a = sp(1, "a");
    let b = sp(2, "b");
    let msg = format!("{}\0{}\0", full(&a), full(&b));
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("accept");
        s.write_all(msg.as_bytes()).expect("write");
    });
    let roots =
        ekabuild_gc::roots::request_runtime_roots(&sock, &StoreDir::default()).expect("roots");
    server.join().expect("join");
    assert_eq!(roots.len(), 2);
    assert_eq!(labels(&roots, &a), vec![CENSORED.to_owned()]);
}

/// What `ekabuild-roots` serves: every permanent root's store path,
/// unchecked, stale links kept; an unreadable root is an error.
#[test]
fn permanent_roots_unchecked() {
    let t = tempfile::tempdir().expect("tempdir");
    let l = layout(&t.path().join("state"));
    let (a, b) = (sp(1, "a"), sp(2, "b"));
    fs::create_dir_all(l.auto_roots_dir()).expect("mkdir");
    fs::create_dir_all(l.profiles_dir()).expect("mkdir");
    symlink(full(&a), l.gcroots_dir().join("a")).expect("symlink");
    let home = t.path().join("home");
    fs::create_dir_all(&home).expect("mkdir");
    symlink(full(&b), home.join("result")).expect("symlink");
    l.add_indirect_root(&home.join("result")).expect("indirect");
    l.add_indirect_root(&t.path().join("gone"))
        .expect("indirect");
    let roots = l.find_permanent_roots_unchecked().expect("roots");
    assert_eq!(roots.keys().cloned().collect::<Vec<_>>(), vec![a, b]);
    // The stale link is left for the daemon to remove.
    assert_eq!(fs::read_dir(l.auto_roots_dir()).expect("auto").count(), 2);
}

#[test]
fn roots_daemon_sentinel() {
    use std::io::Write;
    use std::os::unix::net::UnixListener;
    let t = tempfile::tempdir().expect("tempdir");
    let sock = t.path().join("roots.sock");
    let a = sp(1, "a");
    let ask = |reply: String, complete: bool| {
        let _ = fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            s.write_all(reply.as_bytes()).expect("write");
        });
        let r = ekabuild_gc::roots::request_roots(&sock, &StoreDir::default(), complete);
        server.join().expect("join");
        r
    };
    let sentinel = format!("/nix/store/{}", ekabuild_gc::roots::COMPLETE_SENTINEL);
    let roots = ask(format!("{}\0{sentinel}\0", full(&a)), true).expect("complete");
    assert_eq!(roots.keys().cloned().collect::<Vec<_>>(), vec![a.clone()]);
    assert!(ask(format!("{}\0", full(&a)), true).is_err());
    assert!(ask(format!("{sentinel}\0{}\0", full(&a)), true).is_err());
    assert!(ask(String::new(), true).is_err());
    // An error line from the helper is not a store path.
    assert!(ask("error: ekabuild-roots: x\0".into(), true).is_err());
    // Upstream's daemon (no sentinel) when completeness is not required.
    assert_eq!(ask(format!("{}\0", full(&a)), false).expect("ok").len(), 1);
}

/// A relocated store (concern 36): processes running from the physical
/// store dir are runtime roots too, named under the logical dir.
#[test]
fn relocated_proc_runtime_roots() {
    let t = tempfile::tempdir().expect("tempdir");
    let proc_dir = t.path().join("proc");
    let phys = "/ekabuild-root/nix/store";
    let p = proc_dir.join("77");
    fs::create_dir_all(p.join("fd")).expect("mkdir");
    symlink(format!("{phys}/{}/bin/sh", sp(1, "exe")), p.join("exe")).expect("symlink");
    symlink(format!("/nix/store/{}", sp(2, "logical")), p.join("cwd")).expect("symlink");
    symlink(format!("{phys}/{}/x", sp(3, "fd")), p.join("fd/3")).expect("symlink");
    fs::write(
        p.join("maps"),
        format!(
            "7f00-7f01 r-xp 00000000 fd:01 1 {phys}/{}/lib/libm.so\n",
            sp(4, "maps")
        ),
    )
    .expect("write");
    fs::write(
        p.join("environ"),
        format!("PATH={phys}/{}/bin\0", sp(5, "env")),
    )
    .expect("write");
    let names =
        |roots: &Roots| -> Vec<String> { roots.keys().map(|p| p.name().to_owned()).collect() };
    // Upstream's scan (logical dir only) sees the cwd, and the environment
    // (its regex also matches the logical dir inside the physical one).
    let plain = find_runtime_roots_unchecked(&proc_dir, &StoreDir::default()).expect("scan");
    let mut plain = names(&plain);
    plain.sort();
    assert_eq!(plain, vec!["env", "logical"]);
    let mut l = layout(&t.path().join("state"));
    l.real_store_dir = Some(phys.into());
    let roots = l.find_runtime_roots_unchecked(&proc_dir).expect("scan");
    let mut got = names(&roots);
    got.sort();
    assert_eq!(got, vec!["env", "exe", "fd", "logical", "maps"]);
    assert_eq!(
        labels(&roots, &sp(1, "exe")),
        vec![format!("{}/77/exe", proc_dir.display())]
    );
    // A trailing slash or the logical dir itself changes nothing.
    l.real_store_dir = Some(format!("{phys}/").into());
    assert_eq!(
        l.find_runtime_roots_unchecked(&proc_dir)
            .expect("scan")
            .len(),
        5
    );
    l.real_store_dir = Some("/nix/store".into());
    assert_eq!(
        l.find_runtime_roots_unchecked(&proc_dir)
            .expect("scan")
            .len(),
        2
    );
}

/// Concern 223: a privileged reader (root, `ekabuild-roots`) skips roots
/// even it cannot read, as upstream's root daemon does, and reports them;
/// an unprivileged one fails.
#[test]
fn privileged_reader_skips_unreadable_roots() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().expect("tempdir");
    let mut l = layout(&t.path().join("state"));
    let (a, b) = (sp(1, "a"), sp(2, "b"));
    fs::create_dir_all(l.gcroots_dir()).expect("mkdir");
    symlink(full(&a), l.gcroots_dir().join("a")).expect("symlink");
    let fuse = t.path().join("fuse");
    fs::create_dir_all(&fuse).expect("mkdir");
    symlink(full(&b), fuse.join("result")).expect("symlink");
    l.add_indirect_root(&fuse.join("result")).expect("indirect");
    fs::set_permissions(&fuse, fs::Permissions::from_mode(0o000)).expect("chmod");
    if fs::symlink_metadata(fuse.join("result")).is_ok() {
        fs::set_permissions(&fuse, fs::Permissions::from_mode(0o755)).expect("chmod");
        eprintln!("skipped: running with permission bypass (root)");
        return;
    }
    l.privileged_reader = Some(false);
    let err = l
        .find_permanent_roots_unchecked()
        .expect_err("unprivileged");
    assert!(
        err.to_string().contains("cannot read potential root"),
        "{err}"
    );
    l.privileged_reader = Some(true);
    let (roots, skipped) = l.find_permanent_roots_reporting().expect("privileged");
    fs::set_permissions(&fuse, fs::Permissions::from_mode(0o755)).expect("chmod");
    assert_eq!(roots.keys().cloned().collect::<Vec<_>>(), vec![a]);
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].path, fuse.join("result"));
}
