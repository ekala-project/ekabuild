//! Concern 57: a store dir that is a bind mount of itself, as NixOS mounts
//! `/nix/store`. A `rename` from anywhere outside that mount fails with
//! `EXDEV` even on the same file system, so materialisation must stage
//! inside the store dir. The test needs a user and mount namespace
//! (`unshare -Urm`); without one it is skipped with a message.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;
use std::process::Command;

use ekabuild_core::{StorePath, UnkeyedValidPathInfo, nix32};
use ekabuild_store::tmpdir::{StoreTmpDir, TMP_PREFIX, sweep_stale};
use ekabuild_store::{AddNar, Store, StoreConfig, make_tree_writable};

const INNER_ENV: &str = "EKABUILD_BIND_MOUNT_TEST_DIR";

fn sp(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("{}-{name}", nix32::encode(&[7u8; 20]))).unwrap()
}

fn unshare_works() -> bool {
    Command::new("unshare")
        .args(["-Urm", "true"])
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn materialises_into_a_self_bind_mounted_store_dir() {
    if !unshare_works() {
        eprintln!("skipped: `unshare -Urm` is not available here");
        return;
    }
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let exe = std::env::current_exe().unwrap();
    let out = Command::new("unshare")
        .arg("-Urm")
        .arg(&exe)
        .args(["--exact", "inner_bind_mounted", "--ignored", "--nocapture"])
        .env(INNER_ENV, tmp.path())
        .output()
        .unwrap();
    let _ = make_tree_writable(tmp.path());
    assert!(
        out.status.success(),
        "inner test failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // Make sure the inner test really ran.
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// Runs inside the namespace (spawned by the test above).
#[test]
#[ignore = "run by materialises_into_a_self_bind_mounted_store_dir"]
fn inner_bind_mounted() {
    let Some(dir) = std::env::var_os(INNER_ENV) else {
        return;
    };
    let dir = Path::new(&dir);
    let store_dir = dir.join("store");
    let state = dir.join("state");
    fs::create_dir_all(&store_dir).unwrap();
    let st = Command::new("mount")
        .arg("--bind")
        .arg(&store_dir)
        .arg(&store_dir)
        .status()
        .unwrap();
    assert!(st.success(), "mount --bind failed");

    // The hazard is real: a rename from the state dir into the store dir
    // crosses mounts.
    fs::create_dir_all(&state).unwrap();
    fs::write(state.join("probe"), b"x").unwrap();
    let e = fs::rename(state.join("probe"), store_dir.join("probe")).unwrap_err();
    assert_eq!(e.raw_os_error(), Some(18), "expected EXDEV, got {e}");

    let store = Store::open(&state, StoreConfig::isolated()).unwrap();
    let src = dir.join("src");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("sub/file"), b"hello").unwrap();
    let nar = ekabuild_nar::dump_path(&src, Vec::new()).unwrap();
    let p = sp("bound");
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
    let r = store
        .materialise(std::slice::from_ref(&p), &store_dir)
        .unwrap();
    assert!(r.failed.is_empty(), "{:?}", r.failed);
    assert_eq!(r.materialised, vec![p.clone()]);
    assert_eq!(
        fs::read(store_dir.join(p.base_name()).join("sub/file")).unwrap(),
        b"hello"
    );
    // No staging directory is left behind.
    let left: Vec<_> = fs::read_dir(&store_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| n.to_string_lossy().starts_with(TMP_PREFIX))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    println!("bind-mounted store dir: ok");
}

/// The staging directory naming and locking rule (`tmp-*` with an
/// exclusive `flock`, `nix:src/libstore/gc.cc:579-586`), without
/// namespaces.
#[test]
fn staging_dirs_are_locked_tmp_dirs_in_the_store_dir() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store_dir = tmp.path();
    let d = StoreTmpDir::new(store_dir).unwrap();
    assert!(d.name().starts_with("tmp-"), "{}", d.name());
    assert_eq!(d.path().parent(), Some(store_dir));
    // Locked: a GC (and the sweep) leave it alone.
    assert_eq!(
        ekabuild_gc_like_try_lock(&d.path()),
        Err(rustix::io::Errno::WOULDBLOCK)
    );
    assert_eq!(sweep_stale(store_dir).unwrap(), 0);
    assert!(d.path().is_dir());
    let path = d.path();
    drop(d);
    assert!(!path.exists());

    // A leftover from a crash (unlocked) is swept.
    fs::create_dir(store_dir.join(format!("{TMP_PREFIX}1-2"))).unwrap();
    fs::write(store_dir.join(format!("{TMP_PREFIX}1-2/x")), b"x").unwrap();
    assert_eq!(sweep_stale(store_dir).unwrap(), 1);
    assert!(!store_dir.join(format!("{TMP_PREFIX}1-2")).exists());
}

/// What a GC does before deleting a `tmp-*` entry: try an exclusive,
/// non-blocking `flock` on it.
fn ekabuild_gc_like_try_lock(p: &Path) -> Result<(), rustix::io::Errno> {
    let f = fs::File::open(p).unwrap();
    rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive)
}
