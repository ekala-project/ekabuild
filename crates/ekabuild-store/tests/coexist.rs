//! Coexistence on open: the policy decides Owner/Guest/Refuse, Owner holds
//! the fence, Guest never writes the shared store dir.
//!
//! Every test uses a fake Nix state dir in a temp dir, except
//! `system_defaults_are_never_owner`, which only runs passive detection
//! against the real one (`Auto` never opens `big-lock`).

// Test-only file: helpers outside `#[test]` fns may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use ekabuild_coexist::{DetectOptions, NixStateDir, Requested};
use ekabuild_store::coexist::SYSTEM_STORE_DIR;
use ekabuild_store::{Coexistence, NixCoexist, Store, StoreConfig, StoreError, StoreMode};
use rustix::fs::FlockOperation;

const HOLDER_ENV: &str = "EKABUILD_STORE_SHARED_LOCK_HOLDER";

/// A fake `/nix/var/nix` with `db/big-lock`, `gc.lock`, `temproots/` and
/// the daemon socket directory, plus a fake store dir.
fn fake_nix(root: &Path) -> NixStateDir {
    let state = NixStateDir::new(root.join("nix/var/nix"));
    fs::create_dir_all(state.db_dir()).unwrap();
    fs::create_dir_all(state.temproots()).unwrap();
    fs::create_dir_all(state.daemon_socket().parent().unwrap()).unwrap();
    File::create(state.big_lock()).unwrap();
    File::create(state.gc_lock()).unwrap();
    fs::create_dir_all(root.join("nix/store")).unwrap();
    state
}

/// Detection without systemd (this machine's real nix-daemon units would
/// otherwise count) and without the process scan.
fn quiet() -> DetectOptions {
    DetectOptions {
        systemd: false,
        scan_processes: false,
        ..DetectOptions::default()
    }
}

fn config(root: &Path, state: &NixStateDir, mode: Requested) -> StoreConfig {
    StoreConfig::isolated().with_coexist(Coexistence::Nix(
        NixCoexist::new(state.clone(), mode)
            .with_store_dir(root.join("nix/store"))
            .with_detect(quiet()),
    ))
}

/// What a C++ `LocalStore` does on open: `LOCK_SH` on a fresh open of
/// big-lock (non-blocking here).
fn localstore_lock(state: &NixStateDir) -> rustix::io::Result<File> {
    let f = File::options()
        .read(true)
        .write(true)
        .open(state.big_lock())
        .unwrap();
    rustix::fs::flock(&f, FlockOperation::NonBlockingLockShared).map(|()| f)
}

/// [`localstore_lock`] after a fence was dropped. A test thread that is
/// spawning a child at that moment briefly shares every fd (between `fork`
/// and `exec`, `O_CLOEXEC` fds are still open), and with it the `flock`,
/// so retry for a while.
fn localstore_lock_after_release(state: &NixStateDir) -> rustix::io::Result<File> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match localstore_lock(state) {
            Err(rustix::io::Errno::WOULDBLOCK) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            r => return r,
        }
    }
}

#[test]
fn owner_holds_the_fence_and_excludes_a_second_owner() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let state = fake_nix(tmp.path());
    let owner = Store::open(
        tmp.path().join("ek1"),
        config(tmp.path(), &state, Requested::Owner),
    )
    .unwrap();
    assert_eq!(owner.mode(), StoreMode::Owner);
    assert!(owner.fence().is_some());
    // C++ store openers are fenced out.
    assert_eq!(
        localstore_lock(&state).err(),
        Some(rustix::io::Errno::WOULDBLOCK)
    );
    // Owner may materialise into the shared store dir.
    owner
        .check_writable_store_dir(&tmp.path().join("nix/store"))
        .unwrap();

    // A second owner (another ekabuild state dir) is refused, and creates
    // nothing.
    let ek2 = tmp.path().join("ek2");
    let e = Store::open(&ek2, config(tmp.path(), &state, Requested::Owner)).unwrap_err();
    match &e {
        StoreError::Refused {
            conflicts,
            evidence,
            ..
        } => {
            assert!(conflicts.iter().any(|c| c.contains("locked")), "{e}");
            assert!(evidence.contains("big-lock"), "{e}");
        }
        other => panic!("expected Refused, got {other}"),
    }
    assert!(!ek2.exists());

    // Dropping the Store releases the fence.
    drop(owner);
    drop(localstore_lock_after_release(&state).unwrap());
    let again = Store::open(&ek2, config(tmp.path(), &state, Requested::Owner)).unwrap();
    assert_eq!(again.mode(), StoreMode::Owner);
}

#[test]
fn owner_adopts_an_inherited_fence_fd() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let state = fake_nix(tmp.path());
    // A previous incarnation's fence, handed over as an fd (fd store).
    let fd = ekabuild_coexist::Fence::try_acquire(&state)
        .unwrap()
        .into_owned_fd();
    // Auto with an adopted fence is Owner.
    let cfg = StoreConfig::isolated().with_coexist(Coexistence::Nix(
        NixCoexist::new(state.clone(), Requested::Auto)
            .with_store_dir(tmp.path().join("nix/store"))
            .with_detect(quiet())
            .with_fence_fd(fd),
    ));
    let store = Store::open(tmp.path().join("ek"), cfg).unwrap();
    assert_eq!(store.mode(), StoreMode::Owner);
    assert!(localstore_lock(&state).is_err());
    drop(store);
    assert!(localstore_lock_after_release(&state).is_ok());
}

/// Kills the child when dropped (also on a failed assertion).
struct Holder(Child);

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Holds `LOCK_SH` on big-lock in another process, like a C++ `LocalStore`.
fn spawn_shared_holder(state: &NixStateDir) -> Holder {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "shared_lock_holder",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(HOLDER_ENV, state.big_lock())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        assert!(out.read_line(&mut line).unwrap() > 0, "holder died");
        if line.trim_end().ends_with("LOCKED") {
            break;
        }
    }
    Holder(child)
}

#[test]
fn shared_lock_holder() {
    let Some(path) = std::env::var_os(HOLDER_ENV) else {
        return; // Only runs when spawned by `spawn_shared_holder`.
    };
    let f = File::options().read(true).write(true).open(path).unwrap();
    rustix::fs::flock(&f, FlockOperation::LockShared).unwrap();
    // Straight to fd 1: the test harness may capture `println!`.
    let mut out = std::io::stdout();
    out.write_all(b"LOCKED\n").unwrap();
    out.flush().unwrap();
    // Hold until the parent closes stdin.
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
}

#[test]
fn foreign_shared_lock_forces_refuse() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let state = fake_nix(tmp.path());
    let holder = spawn_shared_holder(&state);
    let pid = holder.0.id();

    for mode in [Requested::Owner, Requested::Auto] {
        let ek = tmp.path().join("ek");
        let e = Store::open(&ek, config(tmp.path(), &state, mode)).unwrap_err();
        let StoreError::Refused {
            conflicts,
            evidence,
            ..
        } = &e
        else {
            panic!("{mode:?}: expected Refused, got {e}");
        };
        if mode == Requested::Owner {
            // Refused on the evidence, before trying the lock.
            assert!(
                conflicts
                    .iter()
                    .any(|c| c.contains("LocalStore") && c.contains(&pid.to_string())),
                "{e}"
            );
        }
        assert!(evidence.contains(&format!("LOCK_SH pid {pid}")), "{e}");
        assert!(!ek.exists());
    }
    // The holder's lock was never disturbed.
    assert!(localstore_lock(&state).is_ok());
    drop(holder);
}

#[test]
fn guest_never_writes_the_shared_store_dir() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let state = fake_nix(tmp.path());
    // A "nix-daemon" listening on the daemon socket (this process).
    let _listener = std::os::unix::net::UnixListener::bind(state.daemon_socket()).unwrap();
    // Auto with a daemon and no fence is Guest.
    let store = Store::open(
        tmp.path().join("ek"),
        config(tmp.path(), &state, Requested::Auto),
    )
    .unwrap();
    assert_eq!(store.mode(), StoreMode::Guest);
    assert!(store.fence().is_none());
    // No fence: C++ LocalStores open the store as usual.
    drop(localstore_lock(&state).unwrap());

    let shared = tmp.path().join("nix/store");
    for target in [
        shared.clone(),
        shared.join("."),
        tmp.path().join("nix/./store"),
    ] {
        let e = store.materialise(&[], &target).unwrap_err();
        assert!(
            matches!(
                e,
                StoreError::ReadOnlyStoreDir {
                    mode: StoreMode::Guest,
                    ..
                }
            ),
            "{}: {e}",
            target.display()
        );
    }
    // Through a symlink, too.
    std::os::unix::fs::symlink(&shared, tmp.path().join("alias")).unwrap();
    assert!(matches!(
        store.materialise(&[], &tmp.path().join("alias")),
        Err(StoreError::ReadOnlyStoreDir { .. })
    ));
    assert!(fs::read_dir(&shared).unwrap().next().is_none());
    // Elsewhere is fine.
    let private = tmp.path().join("private-store");
    fs::create_dir_all(&private).unwrap();
    store.materialise(&[], &private).unwrap();
    drop(store);

    // Without a daemon, Auto refuses and explicit Guest proceeds.
    drop(_listener);
    let e = Store::open(
        tmp.path().join("ek"),
        config(tmp.path(), &state, Requested::Auto),
    )
    .unwrap_err();
    assert!(matches!(e, StoreError::Refused { .. }), "{e}");
    assert!(e.to_string().contains("no C++ nix-daemon"), "{e}");
    let guest = Store::open(
        tmp.path().join("ek"),
        config(tmp.path(), &state, Requested::Guest),
    )
    .unwrap();
    assert_eq!(guest.mode(), StoreMode::Guest);
    assert!(
        guest
            .coexist_warnings()
            .iter()
            .any(|w| w.to_string().contains("no C++ nix-daemon"))
    );
}

#[test]
fn isolated_store_refuses_the_system_store_dir() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store = Store::open(tmp.path().join("ek"), StoreConfig::isolated()).unwrap();
    assert_eq!(store.mode(), StoreMode::Isolated);
    // Refused before anything is opened or written.
    assert!(matches!(
        store.materialise(&[], Path::new(SYSTEM_STORE_DIR)),
        Err(StoreError::ReadOnlyStoreDir {
            mode: StoreMode::Isolated,
            ..
        })
    ));
    store.check_writable_store_dir(tmp.path()).unwrap();
}

/// The safe default: `Auto` against the real `/nix/var/nix` is Guest (a
/// nix-daemon runs) or Refuse, never Owner, and never takes a lock there
/// (`Auto` never opens big-lock; detection is passive).
#[test]
fn system_defaults_are_never_owner() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    match Store::open(tmp.path().join("ek"), StoreConfig::default()) {
        Ok(store) => {
            assert_eq!(store.mode(), StoreMode::Guest);
            assert!(store.fence().is_none());
            assert!(matches!(
                store.materialise(&[], Path::new(SYSTEM_STORE_DIR)),
                Err(StoreError::ReadOnlyStoreDir { .. })
            ));
        }
        Err(StoreError::Refused { .. }) => {}
        Err(e) => panic!("unexpected error: {e}"),
    }
}

/// Decision 12: in normal operation an owner store never writes Nix's
/// `db.sqlite` (only `ekabuild rollback --to-nix` may, Decision 37 (b)).
/// An owner adds, materialises into the shared store dir, runs the
/// takeover import (which reads the DB), restarts and compacts while a
/// "nix-daemon" connection keeps the DB in WAL mode; the DB and its WAL
/// stay byte-for-byte unchanged.
#[test]
fn owner_never_writes_the_nix_db() {
    use ekabuild_core::{StorePath, UnkeyedValidPathInfo};
    use ekabuild_store::{AddNar, CompactOptions, TakeoverOptions};

    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let state = fake_nix(tmp.path());
    let nix_src = std::env::var_os("EKABUILD_NIX_SRC")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nix")
        });
    let schema = fs::read_to_string(nix_src.join("src/libstore/schema.sql"))
        .expect("upstream Nix source (EKABUILD_NIX_SRC) with src/libstore/schema.sql");
    let db = state.db_sqlite();
    let cxx = rusqlite::Connection::open(&db).unwrap();
    let _: String = cxx
        .query_row("pragma journal_mode = wal", [], |r| r.get(0))
        .unwrap();
    cxx.execute_batch(&schema).unwrap();
    let snapshot = || {
        let mut out = Vec::new();
        for f in ["db.sqlite", "db.sqlite-wal"] {
            let p = state.db_dir().join(f);
            let m = fs::metadata(&p).unwrap();
            out.push((f, fs::read(&p).unwrap(), m.modified().unwrap()));
        }
        out
    };
    let before = snapshot();

    let sd = tmp.path().join("nix/store");
    let ek = tmp.path().join("ek");
    let store = Store::open(&ek, config(tmp.path(), &state, Requested::Owner)).unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::write(src.join("bin/hello"), b"hello\n").unwrap();
    let nar = ekabuild_nar::dump_path(&src, Vec::new()).unwrap();
    let p = StorePath::from_base_name("00000000000000000000000000000001-hello").unwrap();
    store
        .add_nar(
            &nar[..],
            &AddNar {
                path: p.clone(),
                expected: None,
                info: Some(UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash())),
            },
        )
        .unwrap();
    let r = store.materialise(std::slice::from_ref(&p), &sd).unwrap();
    assert!(sd.join(p.base_name()).join("bin/hello").exists(), "{r:?}");
    let nix = ekabuild_db::nixdb::NixDb::open(
        &db,
        ekabuild_db::nixdb::NixDbOptions {
            store_dir: ekabuild_core::StoreDir::new(sd.to_str().unwrap()),
            ..Default::default()
        },
    )
    .unwrap();
    store
        .takeover_import(&nix, &sd, &TakeoverOptions::default())
        .unwrap();
    drop(nix);
    drop(store);
    let store = Store::open(&ek, config(tmp.path(), &state, Requested::Owner)).unwrap();
    store.compact_objects(&CompactOptions::default()).unwrap();
    drop(store);

    assert!(
        before == snapshot(),
        "an owner store changed Nix's db.sqlite or its WAL"
    );
    drop(cxx);
}
