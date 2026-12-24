//! Store-dir parity: `OptimiseStore` and `auto-optimise-store` hard-link
//! to `<store>/.links` as upstream, GC cleans `.links`, `VerifyStore`
//! checks (and repairs) the store dir, and `NarFromPath` dumps it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use common::*;
use ekabuild_core::StorePath;
use ekabuild_wire::daemon::{GcOptions, GcPaths, GcResults, Request, Response, VerifyStoreRequest};
use ekabuild_wire::worker::GcAction;

fn ino(p: &Path) -> u64 {
    std::fs::symlink_metadata(p).unwrap().ino()
}

fn links(store: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(store.join(".links"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect()
}

async fn add(c: &mut Client, name: &str) -> StorePath {
    let nar = dir_nar();
    let p = input_addressed(name);
    c.call_framed(&nar_req(info_for(p.clone(), &nar)), &nar)
        .await
        .unwrap();
    p
}

fn verify(check_contents: bool, repair: bool) -> Request {
    Request::VerifyStore(VerifyStoreRequest {
        check_contents,
        repair,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn optimise_verify_and_gc_like_upstream() {
    let d = Daemon::start(&["--force-trusted"], "");
    let store = d.root().join("store");
    // Created on open, as upstream's `LocalStore`.
    assert!(store.join(".links").is_dir());
    let mut c = d.connect().await;

    // Without auto-optimise-store: separate inodes.
    let a = add(&mut c, "a").await;
    let b = add(&mut c, "b").await;
    let hello = |p: &StorePath| store.join(p.base_name()).join("bin/hello");
    assert_ne!(ino(&hello(&a)), ino(&hello(&b)));

    // `nix-store --optimise`: b's file and symlink become links to a's.
    let (log, r) = c.call_logged(&Request::OptimiseStore).await;
    r.unwrap();
    assert!(
        log.contains("0.0 KiB freed by hard-linking 2 files"),
        "{log:?}"
    );
    assert_eq!(ino(&hello(&a)), ino(&hello(&b)));
    let st = std::fs::symlink_metadata(hello(&a)).unwrap();
    assert_eq!(st.nlink(), 3);
    assert_eq!(st.mode() & 0o7777, 0o555);
    let bin = std::fs::symlink_metadata(store.join(b.base_name()).join("bin")).unwrap();
    assert_eq!((bin.mode() & 0o7777, bin.mtime()), (0o555, 1));
    assert_eq!(links(&store).len(), 2);
    let (log, r) = c.call_logged(&Request::OptimiseStore).await;
    r.unwrap();
    assert!(log.contains("freed by hard-linking 0 files"), "{log:?}");

    // auto-optimise-store: linked when added.
    c.call(&set_options(&[("auto-optimise-store", "true")]))
        .await
        .unwrap();
    let e = add(&mut c, "e").await;
    assert_eq!(ino(&hello(&a)), ino(&hello(&e)));

    // The NAR comes from the store dir, and verify checks it.
    let (log, r) = c.call_logged(&verify(true, false)).await;
    assert!(matches!(r.unwrap(), Response::Bool(false)), "{log}");
    assert!(log.contains("checking link hashes..."), "{log}");
    // Replace a's file by a modified one (a new inode: b, e and `.links`
    // keep the old one).
    let h = hello(&a);
    let dir = h.parent().unwrap().to_owned();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::remove_file(&h).unwrap();
    std::fs::write(&h, b"#!xx\n").unwrap();
    std::fs::set_permissions(&h, std::fs::Permissions::from_mode(0o555)).unwrap();
    let nar = c.nar_from_path(&a).await;
    assert!(
        nar.windows(5).any(|w| w == b"#!xx\n"),
        "NarFromPath must dump the store dir"
    );
    let (log, r) = c.call_logged(&verify(true, false)).await;
    assert!(matches!(r.unwrap(), Response::Bool(true)), "{log}");
    assert!(log.contains("was modified! expected hash"), "{log}");
    // Repair rewrites the tree from the CAS.
    let (log, r) = c.call_logged(&verify(true, true)).await;
    r.unwrap();
    assert_eq!(std::fs::read(&h).unwrap(), b"#!sh\n", "{log}");
    let (log, r) = c.call_logged(&verify(true, false)).await;
    assert!(matches!(r.unwrap(), Response::Bool(false)), "{log}");

    // A path removed behind our back is invalidated.
    let es = store.join(e.base_name());
    ekabuild_store::make_tree_writable(&es).unwrap();
    std::fs::remove_dir_all(&es).unwrap();
    let (log, r) = c.call_logged(&verify(false, false)).await;
    assert!(matches!(r.unwrap(), Response::Bool(false)), "{log}");
    assert!(
        log.contains("disappeared, removing from database..."),
        "{log}"
    );
    assert!(!c.is_valid(&e).await);

    // GC deletes everything and then the unused links (another session:
    // this one's adds are its temp roots).
    drop(c);
    let mut c = d.connect().await;
    let r = match c
        .call(&Request::CollectGarbage(GcOptions {
            action: GcAction::DeleteDead,
            paths: GcPaths::WholeStore,
            ignore_liveness: false,
            max_freed: u64::MAX,
        }))
        .await
        .unwrap()
    {
        Response::Gc(r) => r,
        r => panic!("{r:?}"),
    };
    let GcResults { paths, .. } = r;
    assert!(paths.len() >= 2, "{paths:?}");
    assert!(links(&store).is_empty(), "{:?}", links(&store));
}
