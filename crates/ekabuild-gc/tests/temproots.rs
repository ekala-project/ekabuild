//! `temproots/*` files and the `gc-socket` handshake.

mod common;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use common::{full, sp};
use ekabuild_core::StoreDir;
use ekabuild_gc::fsutil::GcLockFile;
use ekabuild_gc::{
    CENSORED, GcSocketServer, Roots, StaleTempRoots, TempRootRegistry, TempRootsClient,
    find_temp_roots,
};
use rustix::fs::{FlockOperation, flock};

fn live_file(path: &std::path::Path, contents: &[u8]) -> File {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .expect("open");
    flock(&f, FlockOperation::LockExclusive).expect("flock");
    f.write_all(contents).expect("write");
    f
}

#[test]
fn live_stale_hidden_and_partial() {
    let t = tempfile::tempdir().expect("tempdir");
    let dir = t.path().join("temproots");
    fs::create_dir_all(&dir).expect("mkdir");
    let (a, b, c) = (sp(1, "a"), sp(2, "b"), sp(3, "c"));
    // Live: two complete entries and a partial one.
    let partial = &full(&c)[..20];
    let _live = live_file(
        &dir.join("4242"),
        format!("{}\0{}\0{partial}", full(&a), full(&b)).as_bytes(),
    );
    // Stale (unlocked).
    fs::write(dir.join("999"), format!("{}\0", full(&c))).expect("write");
    let mut stale_handle = File::open(dir.join("999")).expect("open");
    // Hidden: ignored even though unlocked and garbage.
    fs::write(dir.join(".keep"), b"garbage").expect("write");

    let mut roots = Roots::new();
    find_temp_roots(
        &dir,
        &StoreDir::default(),
        StaleTempRoots::Keep,
        false,
        &mut roots,
    )
    .expect("read");
    assert_eq!(roots.len(), 2);
    assert_eq!(roots[&a].iter().collect::<Vec<_>>(), vec!["{temp:4242}"]);
    assert!(dir.join("999").exists(), "Keep leaves stale files");

    let mut roots = Roots::new();
    find_temp_roots(
        &dir,
        &StoreDir::default(),
        StaleTempRoots::Remove,
        true,
        &mut roots,
    )
    .expect("read");
    assert_eq!(roots[&b].iter().collect::<Vec<_>>(), vec![CENSORED]);
    assert!(!roots.contains_key(&c));
    assert!(!dir.join("999").exists(), "stale file removed");
    let mut contents = String::new();
    stale_handle.read_to_string(&mut contents).expect("read");
    assert!(
        contents.starts_with('d'),
        "GC writes \"d\" at offset 0 of a removed file"
    );
    assert!(dir.join(".keep").exists());
    assert!(dir.join("4242").exists());
}

#[test]
fn malformed_entry_is_an_error() {
    let t = tempfile::tempdir().expect("tempdir");
    let dir = t.path().join("temproots");
    fs::create_dir_all(&dir).expect("mkdir");
    let _live = live_file(&dir.join("1"), b"/not/a/store/path\0");
    let mut roots = Roots::new();
    assert!(
        find_temp_roots(
            &dir,
            &StoreDir::default(),
            StaleTempRoots::Keep,
            false,
            &mut roots
        )
        .is_err()
    );
}

#[test]
fn missing_dir_is_empty() {
    let t = tempfile::tempdir().expect("tempdir");
    let mut roots = Roots::new();
    find_temp_roots(
        &t.path().join("x"),
        &StoreDir::default(),
        StaleTempRoots::Remove,
        true,
        &mut roots,
    )
    .expect("ok");
    assert!(roots.is_empty());
}

#[test]
fn client_without_gc_appends_to_file() {
    let t = tempfile::tempdir().expect("tempdir");
    let dir = t.path().join("temproots");
    let a = sp(1, "a");
    let mut client = TempRootsClient::create(
        StoreDir::default(),
        &dir,
        &t.path().join("gc.lock"),
        &t.path().join("gc-socket/socket"),
    )
    .expect("create");
    let name: u64 = client
        .path()
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.parse().ok())
        .expect("numeric name");
    assert_eq!(
        name & ((1 << 22) - 1),
        u64::from(std::process::id()) & ((1 << 22) - 1)
    );
    client.add(std::slice::from_ref(&a)).expect("add");
    assert_eq!(
        fs::read(client.path()).expect("read"),
        format!("{}\0", full(&a)).into_bytes()
    );

    // A GC sees it as live.
    let mut roots = Roots::new();
    find_temp_roots(
        &dir,
        &StoreDir::default(),
        StaleTempRoots::Remove,
        false,
        &mut roots,
    )
    .expect("read");
    assert!(roots.contains_key(&a));
    let path = client.path().to_owned();
    drop(client);
    assert!(!path.exists());
}

#[test]
fn client_talks_to_gc_socket_while_gc_lock_held() {
    let t = tempfile::tempdir().expect("tempdir");
    let lock_path = t.path().join("gc.lock");
    let sock = t.path().join("gc-socket/socket");
    let registry = TempRootRegistry::new();
    let a = sp(1, "a");

    let epoch = registry.begin_gc();
    let lock = GcLockFile::acquire_exclusive(&lock_path).expect("lock");
    let server =
        GcSocketServer::start(&sock, StoreDir::default(), registry.clone()).expect("server");

    let mut client = TempRootsClient::create(
        StoreDir::default(),
        &t.path().join("temproots"),
        &lock_path,
        &sock,
    )
    .expect("create");
    client.add(std::slice::from_ref(&a)).expect("add");
    assert!(registry.is_temp_root(&a), "root arrived over the socket");
    assert!(fs::read(client.path()).expect("read").ends_with(b"\0"));

    // Garbage is logged but acknowledged; a partial line gets no ack.
    let mut raw = UnixStream::connect(&sock).expect("connect");
    raw.write_all(b"garbage\n").expect("write");
    let mut c = [0u8; 1];
    raw.read_exact(&mut c).expect("ack");
    assert_eq!(&c, b"1");

    server.stop();
    drop(lock);
    drop(epoch);
    assert!(!registry.is_temp_root(&a), "socket roots end with the GC");
    // Upstream leaves the socket file behind.
    assert!(sock.exists());
}
