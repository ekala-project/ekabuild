//! Garbage collection through the daemon: roots, `FindRoots` censoring,
//! every `CollectGarbage` action, `maxFreed`, `DeleteSpecific` errors,
//! temp roots under a concurrent GC, and the `gc-socket` protocol.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::*;
use ekabuild_core::StorePath;
use ekabuild_wire::WorkerVersion;
use ekabuild_wire::daemon::{
    AddPermRootRequest, AddTextToStoreRequest, GcOptions, GcPaths, GcResults, Request, Response,
};
use ekabuild_wire::version::{
    FEATURE_ADD_TEMP_ROOTS, FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS,
    FEATURE_EKABUILD_FORCE_UNTRUSTED, FEATURE_REALISATION_WITH_PATH,
};
use ekabuild_wire::worker::GcAction;

async fn add_text(c: &mut Client, name: &str, text: &str, refs: &[&StorePath]) -> StorePath {
    let req = Request::AddTextToStore(AddTextToStoreRequest {
        name: name.into(),
        text: text.into(),
        references: refs.iter().map(|r| (*r).clone()).collect(),
    });
    match c.call(&req).await.unwrap() {
        Response::Path(p) => p,
        r => panic!("{r:?}"),
    }
}

fn gc(action: GcAction, paths: Option<&[&StorePath]>, max_freed: u64) -> Request {
    Request::CollectGarbage(GcOptions {
        action,
        paths: match paths {
            None => GcPaths::WholeStore,
            Some(p) => GcPaths::Specific {
                paths: p.iter().map(|p| (*p).clone()).collect(),
                delete_referrers: false,
            },
        },
        ignore_liveness: false,
        max_freed,
    })
}

async fn collect(c: &mut Client, req: &Request) -> GcResults {
    match c.call(req).await.unwrap() {
        Response::Gc(r) => r,
        r => panic!("{r:?}"),
    }
}

fn names(d: &Daemon, r: &GcResults) -> BTreeSet<String> {
    r.paths
        .iter()
        .map(|p| {
            p.strip_prefix(&format!("{}/", d.store_dir.as_str()))
                .unwrap()
                .to_owned()
        })
        .collect()
}

fn on_disk(d: &Daemon, p: &StorePath) -> bool {
    d.root()
        .join("store")
        .join(p.base_name())
        .symlink_metadata()
        .is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn roots_actions_and_errors() {
    let d = Daemon::start(&["--force-trusted"], "");
    let mut c1 = d.connect().await;
    let a = add_text(&mut c1, "a", "aaaa", &[]).await;
    let b = add_text(&mut c1, "b", "bbbb", &[&a]).await;
    let dead: Vec<StorePath> = {
        let mut v = Vec::new();
        for i in 0..4 {
            v.push(add_text(&mut c1, &format!("dead{i}"), &"x".repeat(1000 + i), &[]).await);
        }
        v
    };
    // A permanent root for `b` (`nix-build -o result`).
    let link = d.root().join("result");
    let Response::String(root) = c1
        .call(&Request::AddPermRoot(AddPermRootRequest {
            path: b.clone(),
            gc_root: link.to_string_lossy().into_owned(),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(root, link.to_string_lossy());
    assert_eq!(
        std::fs::read_link(&link).unwrap(),
        d.root().join("store").join(b.base_name())
    );
    // The adds were temp roots of c1: nothing is dead yet.
    let r = collect(&mut c1, &gc(GcAction::ReturnDead, None, u64::MAX)).await;
    assert!(r.paths.is_empty(), "{r:?}");
    drop(c1);

    let mut c = d.connect().await;
    // FindRoots: the indirect root, by its link.
    let Response::Roots(roots) = c.call(&Request::FindRoots).await.unwrap() else {
        panic!()
    };
    assert_eq!(
        roots.get(&b),
        Some(&[link.to_string_lossy().into_owned()].into())
    );

    let live = collect(&mut c, &gc(GcAction::ReturnLive, None, u64::MAX)).await;
    let want: BTreeSet<String> = [a.to_string(), b.to_string()].into();
    assert!(want.is_subset(&names(&d, &live)), "{live:?}");
    let r = collect(&mut c, &gc(GcAction::ReturnDead, None, u64::MAX)).await;
    let want: BTreeSet<String> = dead.iter().map(ToString::to_string).collect();
    assert_eq!(names(&d, &r), want);
    assert_eq!(r.bytes_freed, 0);

    // DeleteSpecific of a live path: upstream's error, nothing deleted.
    let e = c
        .call(&gc(GcAction::DeleteSpecific, Some(&[&a]), u64::MAX))
        .await
        .unwrap_err();
    assert_eq!(
        e.msg,
        format!(
            "Cannot delete path '\x1b[35;1m{}\x1b[0m' since it is still alive. To find out \
             why, use: nix-store --query --roots and nix-store --query --referrers",
            d.store_dir.display(&a)
        )
    );
    assert!(c.is_valid(&a).await);
    // ... and of the whole store.
    let e = c
        .call(&gc(GcAction::DeleteSpecific, None, u64::MAX))
        .await
        .unwrap_err();
    assert_eq!(e.msg, "Cannot delete the entire store");
    // ignoreLiveness is refused for everyone.
    let mut req = gc(GcAction::DeleteDead, None, u64::MAX);
    if let Request::CollectGarbage(o) = &mut req {
        o.ignore_liveness = true;
    }
    let e = c.call(&req).await.unwrap_err();
    assert_eq!(e.msg, "you are not allowed to ignore liveness");

    // DeleteSpecific of a dead path.
    let r = collect(
        &mut c,
        &gc(GcAction::DeleteSpecific, Some(&[&dead[0]]), u64::MAX),
    )
    .await;
    assert_eq!(names(&d, &r), [dead[0].to_string()].into());
    assert!(r.bytes_freed >= 1000);
    assert!(!c.is_valid(&dead[0]).await);
    assert!(!on_disk(&d, &dead[0]));

    // maxFreed: stops once more than that was freed.
    let r = collect(&mut c, &gc(GcAction::DeleteDead, None, 1)).await;
    assert_eq!(r.paths.len(), 1, "{r:?}");
    // Whole-store GC with maxFreed 0 does nothing.
    let r = collect(&mut c, &gc(GcAction::DeleteDead, None, 0)).await;
    assert!(r.paths.is_empty());
    let r = collect(&mut c, &gc(GcAction::DeleteDead, None, u64::MAX)).await;
    assert_eq!(r.paths.len(), 2, "{r:?}");
    for p in &dead {
        assert!(!c.is_valid(p).await);
        assert!(!on_disk(&d, p));
    }
    assert!(c.is_valid(&a).await && c.is_valid(&b).await);

    // Without the root, `b` and then `a` go; a deleted path can be added
    // again.
    std::fs::remove_file(&link).unwrap();
    let r = collect(&mut c, &gc(GcAction::DeleteDead, None, u64::MAX)).await;
    assert_eq!(names(&d, &r), [a.to_string(), b.to_string()].into());
    assert_eq!(add_text(&mut c, "a", "aaaa", &[]).await, a);
    assert!(c.is_valid(&a).await && on_disk(&d, &a));
}

#[tokio::test(flavor = "multi_thread")]
async fn find_roots_censors_temp_roots_for_untrusted_clients() {
    let d = Daemon::start(&[], "trusted-users = *\n");
    let mut holder = d.connect().await;
    let p = add_text(&mut holder, "held", "held", &[]).await;
    holder.call(&Request::AddTempRoot(p.clone())).await.unwrap();

    let mut trusted = d.connect().await;
    let Response::Roots(roots) = trusted.call(&Request::FindRoots).await.unwrap() else {
        panic!()
    };
    let labels = roots.get(&p).unwrap();
    assert!(labels.iter().all(|l| l.starts_with("{temp:")), "{labels:?}");

    let v = WorkerVersion::latest().with_features([
        FEATURE_REALISATION_WITH_PATH,
        FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS,
        FEATURE_ADD_TEMP_ROOTS,
        FEATURE_EKABUILD_FORCE_UNTRUSTED,
    ]);
    let mut untrusted = d.connect_with(&v).await;
    let Response::Roots(roots) = untrusted.call(&Request::FindRoots).await.unwrap() else {
        panic!()
    };
    assert_eq!(roots.get(&p), Some(&["{censored}".to_owned()].into()));

    // Once the holder is gone, the path is garbage.
    drop(holder);
    let t0 = Instant::now();
    loop {
        let r = collect(
            &mut trusted,
            &gc(GcAction::DeleteSpecific, Some(&[&p]), u64::MAX),
        )
        .await;
        if !r.paths.is_empty() {
            break;
        }
        // The session ends when the daemon notices the closed connection.
        assert!(t0.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A path added by a session is temp-rooted before it becomes valid, so a
/// GC running concurrently never deletes it while the session lasts.
#[tokio::test(flavor = "multi_thread")]
async fn temp_roots_survive_a_concurrent_gc() {
    let d = Arc::new(Daemon::start(&["--force-trusted"], ""));
    let stop = Arc::new(AtomicBool::new(false));
    let collector = {
        let (d, stop) = (Arc::clone(&d), Arc::clone(&stop));
        tokio::spawn(async move {
            let mut c = d.connect().await;
            let mut runs = 0u32;
            while !stop.load(Ordering::SeqCst) {
                collect(&mut c, &gc(GcAction::DeleteDead, None, u64::MAX)).await;
                runs += 1;
            }
            runs
        })
    };
    let mut adder = d.connect().await;
    let mut added = Vec::new();
    for i in 0..60 {
        let dep = add_text(&mut adder, &format!("dep{i}"), &format!("dep {i}"), &[]).await;
        let p = add_text(&mut adder, &format!("top{i}"), &format!("top {i}"), &[&dep]).await;
        assert!(adder.is_valid(&dep).await, "dep{i} was collected");
        assert!(adder.is_valid(&p).await, "top{i} was collected");
        added.push(dep);
        added.push(p);
    }
    stop.store(true, Ordering::SeqCst);
    let runs = collector.await.unwrap();
    assert!(runs > 0);
    for p in &added {
        assert!(adder.is_valid(p).await, "{p} was collected");
        assert!(on_disk(&d, p));
    }

    // Without the session, they are garbage.
    drop(adder);
    let mut c = d.connect().await;
    let t0 = Instant::now();
    loop {
        collect(&mut c, &gc(GcAction::DeleteDead, None, u64::MAX)).await;
        let mut left = 0;
        for p in &added {
            left += usize::from(c.is_valid(p).await);
        }
        if left == 0 {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "{left} left");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// While a GC runs, `<state>/gc-socket/socket` accepts C++ clients' temp
/// roots: a `"<path>\n"` line, acknowledged with `'1'`.
#[tokio::test(flavor = "multi_thread")]
async fn gc_socket_acknowledges_roots() {
    let d = Arc::new(Daemon::start(&["--force-trusted"], ""));
    let stop = Arc::new(AtomicBool::new(false));
    let collector = {
        let (d, stop) = (Arc::clone(&d), Arc::clone(&stop));
        tokio::spawn(async move {
            let mut c = d.connect().await;
            while !stop.load(Ordering::SeqCst) {
                collect(&mut c, &gc(GcAction::ReturnLive, None, u64::MAX)).await;
            }
        })
    };
    let socket = d.root().join("var/nix/gc-socket/socket");
    let line = format!(
        "{}/0123456789abcdfghijklmnpqrsvwxyz-x\n",
        d.store_dir.as_str()
    );
    let acked = tokio::task::spawn_blocking(move || {
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(60) {
            let Ok(mut s) = std::os::unix::net::UnixStream::connect(&socket) else {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            };
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            if s.write_all(line.as_bytes()).is_err() {
                continue;
            }
            let mut b = [0u8; 1];
            // A server stopping in between closes the connection instead.
            if s.read_exact(&mut b).is_ok() {
                return Some(b[0]);
            }
        }
        None
    })
    .await
    .unwrap();
    stop.store(true, Ordering::SeqCst);
    collector.await.unwrap();
    assert_eq!(acked, Some(b'1'));
    // `gc.lock` exists next to it (taken for every run).
    assert!(d.root().join("var/nix/gc.lock").exists());
}

fn pack_bytes(d: &Daemon) -> u64 {
    std::fs::read_dir(d.root().join("var/nix/ekabuild/cas/packs"))
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap().len())
        .sum()
}

/// Hex text that zstd cannot shrink much.
fn noise(len: usize, seed: u64) -> String {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b"0123456789abcdef"[(x & 15) as usize])
        })
        .collect()
}

/// `<state>/cas/last-compaction`, once a run has recorded its outcome.
fn last_compaction(d: &Daemon) -> Option<String> {
    std::fs::read_to_string(d.root().join("var/nix/ekabuild/cas/last-compaction")).ok()
}

/// Waits (up to 30 s) for a compaction run to record its outcome.
async fn await_compaction(d: &Daemon) -> String {
    let t0 = Instant::now();
    loop {
        if let Some(l) = last_compaction(d) {
            return l;
        }
        assert!(t0.elapsed() < Duration::from_secs(30), "no compaction");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A deleting GC compacts the CAS by the `cas-*` policy, in the background
/// after its reply, and records the outcome for `ekabuild-store-check
/// last-compaction`; `bytesFreed` keeps upstream's meaning (the store dir
/// only).
#[tokio::test(flavor = "multi_thread")]
async fn gc_compacts_the_cas_by_policy() {
    for (conf, reclaim) in [
        (
            "cas-retention-period = 0\ncas-compaction-dead-percent = 1\n",
            true,
        ),
        ("cas-compaction-dead-percent = 1\n", false), // retained 14 days
        (
            "cas-retention-period = 0\ncas-compact-on-gc = false\n",
            false,
        ),
    ] {
        let d = Daemon::start(&["--force-trusted"], conf);
        let mut c = d.connect().await;
        let keep = add_text(&mut c, "keep", &noise(50_000, 99), &[]).await;
        let mut dead = Vec::new();
        for i in 0..4 {
            dead.push(add_text(&mut c, &format!("dead{i}"), &noise(200_000, i), &[]).await);
        }
        drop(c);
        let mut c = d.connect().await;
        c.call(&set_options(&[])).await.unwrap();
        let link = d.root().join("keep-root");
        c.call(&Request::AddPermRoot(AddPermRootRequest {
            path: keep.clone(),
            gc_root: link.to_string_lossy().into_owned(),
        }))
        .await
        .unwrap();
        let before = pack_bytes(&d);
        let (log, r) = c
            .call_logged(&gc(GcAction::DeleteDead, None, u64::MAX))
            .await;
        let Response::Gc(r) = r.unwrap() else {
            panic!()
        };
        // Nothing about the CAS reaches the client (it runs after the reply).
        assert!(!log.contains("CAS compaction"), "{conf}: {log}");
        let want: BTreeSet<String> = dead.iter().map(ToString::to_string).collect();
        assert!(want.is_subset(&names(&d, &r)), "{conf}: {r:?}");
        // The trees only (upstream's `deletePath` accounting): about
        // 4 × 200 kB, never the pack bytes on top.
        assert!(r.bytes_freed >= 800_000, "{conf}: {r:?}");
        assert!(r.bytes_freed < 1_200_000, "{conf}: {r:?}");
        if conf.contains("on-gc = false") {
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(last_compaction(&d), None, "{conf}");
        } else {
            let line = await_compaction(&d).await;
            assert!(line.contains("CAS compaction:"), "{conf}: {line}");
        }
        let after = pack_bytes(&d);
        if reclaim {
            assert!(before - after >= 400_000, "{conf}: {before} -> {after}");
        } else {
            assert!(after >= before, "{conf}: {before} -> {after}");
        }
        // The kept path still renders from the CAS.
        assert!(c.is_valid(&keep).await);
        assert!(!c.nar_from_path(&keep).await.is_empty());
    }
}

/// The GC reply does not wait for CAS compaction (concern 79). Here the
/// run has to wait for an ingest that started before it (a stalled
/// `AddToStoreNar`, for up to the 10 s lease timeout); the reply comes at
/// once all the same, and the run completes when the ingest does.
#[tokio::test(flavor = "multi_thread")]
async fn gc_replies_before_cas_compaction() {
    use tokio::io::AsyncWriteExt as _;
    let d = Daemon::start(
        &["--force-trusted"],
        "cas-retention-period = 0\ncas-compaction-dead-percent = 1\n",
    );
    let mut c = d.connect().await;
    let dead = add_text(&mut c, "dead", &noise(200_000, 1), &[]).await;
    drop(c); // its temp roots go with it
    let mut c = d.connect().await;
    // Another client starts adding a NAR and stalls half-way.
    let nar = file_nar(noise(100_000, 2).as_bytes(), false);
    let req = nar_req(info_for(input_addressed("stalled"), &nar));
    let mut a = d.connect().await;
    a.send(&req).await;
    let (head, tail) = nar.split_at(nar.len() / 2);
    a.w.write_all(&(head.len() as u64).to_le_bytes())
        .await
        .unwrap();
    a.w.write_all(head).await.unwrap();
    a.w.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let t0 = Instant::now();
    let r = collect(&mut c, &gc(GcAction::DeleteDead, None, u64::MAX)).await;
    let took = t0.elapsed();
    assert!(names(&d, &r).contains(&dead.to_string()), "{r:?}");
    assert!(took < Duration::from_secs(5), "GC reply took {took:?}");
    // The run is still waiting for the stalled ingest.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(last_compaction(&d), None);

    // The ingest finishes; so does the run.
    a.w.write_all(&(tail.len() as u64).to_le_bytes())
        .await
        .unwrap();
    a.w.write_all(tail).await.unwrap();
    a.w.write_all(&0u64.to_le_bytes()).await.unwrap();
    a.finish(req.op()).await.unwrap();
    let line = await_compaction(&d).await;
    assert!(line.contains("CAS compaction:"), "{line}");
}

/// `DeleteSpecific` (every `nix-store --delete`) compacts only once the
/// NAR bytes deleted since the last run reach `cas-compaction-dead-percent`
/// of the pack bytes.
#[tokio::test(flavor = "multi_thread")]
async fn delete_specific_compacts_only_when_enough_is_dead() {
    let d = Daemon::start(&["--force-trusted"], "cas-retention-period = 0\n");
    let mut c = d.connect().await;
    let big = add_text(&mut c, "big", &noise(1_000_000, 1), &[]).await;
    let small = add_text(&mut c, "small", &noise(20_000, 2), &[]).await;
    drop(c); // its temp roots go with it
    let mut c = d.connect().await;
    let r = collect(
        &mut c,
        &gc(GcAction::DeleteSpecific, Some(&[&small]), u64::MAX),
    )
    .await;
    assert_eq!(r.paths.len(), 1, "{r:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(last_compaction(&d), None);
    let r = collect(
        &mut c,
        &gc(GcAction::DeleteSpecific, Some(&[&big]), u64::MAX),
    )
    .await;
    assert_eq!(r.paths.len(), 1, "{r:?}");
    let line = await_compaction(&d).await;
    assert!(line.contains("CAS compaction:"), "{line}");
}

/// Automatic GC (`min-free`/`max-free`, upstream `gc-auto.sh` through the
/// daemon): with free space faked by `_NIX_TEST_FREE_SPACE_FILE` above
/// `min-free`, adding a path collects nothing; once it drops below,
/// the next add first collects garbage, up to `max-free` minus the free
/// space; and once a GC left the free space where it is, no new GC runs
/// (97% rule).
#[tokio::test(flavor = "multi_thread")]
async fn auto_gc_on_low_free_space() {
    let fake = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(fake.path(), "1100\n").unwrap();
    let d = Daemon::start_env(
        &["--force-trusted"],
        "min-free = 1K\nmax-free = 2K\nmin-free-check-interval = 0\n",
        &[("_NIX_TEST_FREE_SPACE_FILE", fake.path().as_os_str())],
    );
    let mut c = d.connect().await;
    let garbage: Vec<StorePath> = {
        let mut v = Vec::new();
        for i in 0..3 {
            v.push(add_text(&mut c, &format!("garbage{i}"), &"g".repeat(1000 + i), &[]).await);
        }
        v
    };
    drop(c);
    let alive = |d: &Daemon| garbage.iter().filter(|p| on_disk(d, p)).count();
    let mut c = d.connect().await;
    let _ = add_text(&mut c, "before", "enough space", &[]).await;
    assert_eq!(alive(&d), 3, "no GC with enough free space");

    // Out of space: the next add collects garbage first.
    std::fs::write(fake.path(), "100\n").unwrap();
    let _ = add_text(&mut c, "after", "low on space", &[]).await;
    let left = alive(&d);
    assert!(left < 3, "the auto-GC deleted nothing");
    // `maxFreed` = max-free − free = 1948 bytes: not all of it.
    assert!(left >= 1, "the auto-GC deleted more than maxFreed needed");
    // Still at 100 bytes free, which the GC left: no second GC.
    let _ = add_text(&mut c, "again", "still low", &[]).await;
    assert_eq!(alive(&d), left);
}

/// Concern 202: `gc-reserved-space` bytes are kept in a file next to the
/// database and freed by a deleting GC before it deletes anything
/// (upstream `reservedPath`, `nix:src/libstore/gc.cc`), then reserved again.
#[tokio::test(flavor = "multi_thread")]
async fn gc_frees_the_reserved_space_first() {
    let d = Daemon::start(&["--force-trusted"], "gc-reserved-space = 64K\n");
    let reserved = d.root().join("var/nix/ekabuild/reserved");
    let m = std::fs::metadata(&reserved).unwrap();
    assert_eq!(m.len(), 64 << 10);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(m.permissions().mode() & 0o777, 0o600);
    // Mark it: a file of the right size is kept as it is.
    std::fs::write(&reserved, vec![b'Y'; 64 << 10]).unwrap();
    let mut c = d.connect().await;
    collect(&mut c, &gc(GcAction::ReturnDead, None, u64::MAX)).await;
    assert!(std::fs::read(&reserved).unwrap().iter().all(|b| *b == b'Y'));
    // A deleting GC removed it (and made it anew).
    collect(&mut c, &gc(GcAction::DeleteDead, None, u64::MAX)).await;
    let after = std::fs::read(&reserved).unwrap();
    assert_eq!(after.len(), 64 << 10);
    assert!(after.iter().all(|b| *b != b'Y'));
}

/// A fake roots daemon (`use-roots-daemon`): once armed, its next
/// connection (the GC's) is handed to the test, which holds the GC in
/// "finding roots" (its epoch begun) until it drops the stream. Other
/// connections (`FindRoots`) get an empty answer.
type Stalled = (
    Arc<AtomicBool>,
    std::sync::mpsc::Receiver<std::os::unix::net::UnixStream>,
);

fn stalling_roots_daemon(d: &Daemon) -> Stalled {
    let socket = d.root().join("var/nix/gc-roots-socket/socket");
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let armed = Arc::new(AtomicBool::new(false));
    let (tx, rx) = std::sync::mpsc::channel();
    let a = Arc::clone(&armed);
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(s) = s else { continue };
            if a.swap(false, Ordering::SeqCst) {
                let _ = tx.send(s);
            }
        }
    });
    (armed, rx)
}

/// Polls `FindRoots` until `p` is no longer a root: the daemon noticed the
/// closed connection and ended its session.
async fn until_unrooted(c: &mut Client, p: &StorePath) {
    let t0 = Instant::now();
    loop {
        let Response::Roots(roots) = c.call(&Request::FindRoots).await.unwrap() else {
            panic!()
        };
        if !roots.contains_key(p) {
            return;
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "{p} stays rooted");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Concern 262 (the 7-day soak's cycle 4694): a temp root registered
/// while a GC runs is kept until that run ends, as upstream's `gc-socket`
/// handler keeps it, even if the client disconnects before the GC reaches
/// the path. The soak's `nix-store -r P` (P valid, unrooted) ran while an
/// auto-GC was finding roots; the scheduler's root for P was not visible
/// to the running GC, nor kept, and `nix-store -qR P` right after found P
/// deleted. Here the GC is held in "finding roots" deterministically.
#[tokio::test(flavor = "multi_thread")]
async fn roots_taken_during_a_gc_last_until_its_end() {
    use ekabuild_core::DerivedPath;
    use ekabuild_wire::daemon::BuildPathsRequest;
    use ekabuild_wire::worker::BuildMode;

    let d = Arc::new(Daemon::start(
        &["--force-trusted"],
        "use-roots-daemon = true\n",
    ));
    let (armed, stalled) = stalling_roots_daemon(&d);
    let mut c = d.connect().await;
    // Unrooted garbage: a path with a reference (realised below) and one
    // a client temp-roots (op 11).
    let dep = add_text(&mut c, "dep", "dep", &[]).await;
    let top = add_text(&mut c, "top", "top", &[&dep]).await;
    let held = add_text(&mut c, "held", "held", &[]).await;
    drop(c);
    let mut q = d.connect().await;
    until_unrooted(&mut q, &top).await;

    // A deleting GC, held while it finds roots.
    armed.store(true, Ordering::SeqCst);
    let collector = {
        let d = Arc::clone(&d);
        tokio::spawn(async move {
            let mut g = d.connect().await;
            collect(&mut g, &gc(GcAction::DeleteDead, None, u64::MAX)).await
        })
    };
    let gc_conn =
        tokio::task::spawn_blocking(move || stalled.recv_timeout(Duration::from_secs(30)).unwrap())
            .await
            .unwrap();

    // Meanwhile: `nix-store -r top` (already valid), and `AddTempRoot`;
    // both clients are gone before the GC goes on.
    let mut r = d.connect().await;
    r.call(&Request::BuildPaths(BuildPathsRequest {
        paths: vec![DerivedPath::Opaque(top.clone())],
        mode: BuildMode::Normal,
    }))
    .await
    .unwrap();
    drop(r);
    let mut t = d.connect().await;
    t.call(&Request::AddTempRoot(held.clone())).await.unwrap();
    drop(t);
    until_unrooted(&mut q, &top).await;
    until_unrooted(&mut q, &held).await;

    drop(gc_conn);
    let res = collector.await.unwrap();
    let deleted = names(&d, &res);
    for p in [&top, &dep, &held] {
        assert!(
            !deleted.contains(p.base_name()),
            "the running GC deleted {p}: {deleted:?}"
        );
        assert!(q.is_valid(p).await, "{p} is not valid");
    }

    // The next run finds them dead.
    let res = collect(&mut q, &gc(GcAction::DeleteDead, None, u64::MAX)).await;
    let deleted = names(&d, &res);
    for p in [&top, &dep, &held] {
        assert!(deleted.contains(p.base_name()), "{p} survived: {deleted:?}");
    }
}

/// Concern 76: the GC's progress lines reach the client as upstream's
/// `printInfo` in the daemon's worker (`nix:src/libstore/gc.cc`), filtered
/// by the client's verbosity.
#[tokio::test(flavor = "multi_thread")]
async fn gc_progress_lines_reach_the_client() {
    let d = Daemon::start(&["--force-trusted"], "");
    let dead = {
        // Another connection, whose temp root ends with it.
        let mut adder = d.connect().await;
        add_text(&mut adder, "dead", "dead", &[]).await
    };
    let mut c = d.connect().await;
    c.call(&set_options(&[])).await.unwrap();
    until_unrooted(&mut c, &dead).await;
    let (log, r) = c
        .call_logged(&gc(GcAction::DeleteDead, None, u64::MAX))
        .await;
    let Response::Gc(r) = r.unwrap() else {
        panic!()
    };
    let full = d.store_dir.display(&dead);
    assert!(r.paths.contains(&full), "{r:?}");
    let lines: Vec<&str> = log.lines().collect();
    let pos = |l: &str| {
        lines
            .iter()
            .position(|x| *x == l)
            .unwrap_or_else(|| panic!("no {l:?} in {lines:?}"))
    };
    let order = [
        pos("finding garbage collector roots..."),
        pos("deleting garbage..."),
        pos(&format!("deleting '{full}'")),
        pos("deleting unused links..."),
    ];
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{lines:?}");
    assert!(
        lines.last().is_some_and(
            |l| l.starts_with("note: hard linking is currently saving ") && l.ends_with("iB")
        ),
        "{lines:?}"
    );
    // `ReturnDead` at `lvlInfo`: the walk's line, nothing deleted.
    let (log, _) = c
        .call_logged(&gc(GcAction::ReturnDead, None, u64::MAX))
        .await;
    assert!(log.contains("determining live/dead paths...\n"), "{log}");
    assert!(!log.contains("deleting"), "{log}");
    // A quieter client (`lvlError`) gets none of them.
    let mut quiet = d.connect().await;
    let Request::SetOptions(mut s) = set_options(&[]) else {
        panic!()
    };
    s.verbosity = ekabuild_wire::daemon::Verbosity::Error;
    quiet.call(&Request::SetOptions(s)).await.unwrap();
    let (log, _) = quiet
        .call_logged(&gc(GcAction::DeleteDead, None, u64::MAX))
        .await;
    assert_eq!(log, "");
}

/// Concern 38: in coexistence `guest` the C++ daemon owns the store and
/// runs the GC, so a session's temp roots are published to its
/// `temproots/` (one locked file per session, removed when the session
/// ends) and, while a GC holds `gc.lock`, sent over its `gc-socket` first.
/// Everything is under a temporary relocated store; the "C++ GC" is
/// ekabuild-gc's own `gc.lock` holder and `GcSocketServer`.
#[tokio::test(flavor = "multi_thread")]
async fn guest_publishes_temp_roots_to_the_cpp_gc() {
    use ekabuild_gc::fsutil::GcLockFile;
    use ekabuild_gc::{GcSocketServer, Roots, StaleTempRoots, TempRootRegistry, find_temp_roots};

    let base = ekabuild_store::testutil::TestDir::new().unwrap();
    let rel = base.path().canonicalize().unwrap().join("rel");
    std::fs::create_dir_all(rel.join("nix/store")).unwrap();
    let d = Daemon::start(
        &["--coexistence", "guest", "--store", rel.to_str().unwrap()],
        "",
    );
    let state = rel.join("nix/var/nix");
    let temproots = state.join("temproots");
    let live = |dir: &std::path::Path| {
        let mut roots = Roots::new();
        find_temp_roots(dir, &d.store_dir, StaleTempRoots::Keep, false, &mut roots).unwrap();
        roots
    };
    let path = |c: char, name: &str| {
        StorePath::from_base_name(&format!("{}-{name}", c.to_string().repeat(32))).unwrap()
    };
    let (a, b) = (path('a', "a"), path('b', "b"));

    // No GC running: appended to the session's own file, live while the
    // session lasts.
    let mut c = d.connect().await;
    c.call(&Request::AddTempRoot(a.clone())).await.unwrap();
    let roots = live(&temproots);
    assert_eq!(roots.keys().collect::<Vec<_>>(), [&a], "{roots:?}");
    let files: Vec<_> = std::fs::read_dir(&temproots)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        files.len(),
        1,
        "one file per session (the startup probe's is gone)"
    );
    assert_eq!(
        std::fs::read(&files[0]).unwrap(),
        format!("{}/{a}\0", d.store_dir.as_str()).into_bytes()
    );

    // A GC holds gc.lock: the root reaches it over gc-socket first.
    let registry = TempRootRegistry::new();
    let epoch = registry.begin_gc();
    let lock = GcLockFile::acquire_exclusive(&state.join("gc.lock")).unwrap();
    let server = GcSocketServer::start(
        &state.join("gc-socket/socket"),
        d.store_dir.clone(),
        registry.clone(),
    )
    .unwrap();
    c.call(&Request::AddTempRoot(b.clone())).await.unwrap();
    assert!(registry.is_temp_root(&b), "sent over gc-socket");
    assert!(!registry.is_temp_root(&a), "only new roots are sent");
    let roots = live(&temproots);
    assert!(
        roots.contains_key(&a) && roots.contains_key(&b),
        "{roots:?}"
    );
    server.stop();
    drop(lock);
    drop(epoch);

    // The session ends: its file goes, as a C++ worker's does.
    drop(c);
    let t0 = Instant::now();
    while std::fs::read_dir(&temproots).unwrap().next().is_some() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "temp-roots file left"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The GC trash dir (`gc-trash`) of a test daemon.
fn trash_dir(d: &Daemon) -> std::path::PathBuf {
    d.root().join("var/nix/ekabuild/gc-trash")
}

fn trash_entries(d: &Daemon) -> Vec<String> {
    std::fs::read_dir(trash_dir(d)).map_or_else(
        |_| Vec::new(),
        |r| {
            r.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        },
    )
}

/// Waits until the background unlink has emptied the trash.
async fn until_trash_empty(d: &Daemon) {
    let t0 = Instant::now();
    while !trash_entries(d).is_empty() {
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "trash left: {:?}",
            trash_entries(d)
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A GC with dead paths sharing hard links through `.links`
/// (`OptimiseStore`): its lines (paths aside), `bytesFreed` and deleted
/// set, on a daemon with `gc-trash` (the default) and on one without.
async fn optimised_gc(conf: &str) -> (Daemon, Vec<String>, u64, usize) {
    let d = Daemon::start(&["--force-trusted"], conf);
    let mut c = d.connect().await;
    let body = "same content, long enough to be worth linking ".repeat(40);
    let shared = add_text(&mut c, "shared", &body, &[]).await;
    let a = add_text(&mut c, "a", &body.replace("same", "SAME"), &[&shared]).await;
    for i in 0..3 {
        add_text(&mut c, &format!("twin{i}"), &body, &[]).await;
    }
    add_text(&mut c, "top", "top", &[&a]).await;
    c.call(&Request::OptimiseStore).await.unwrap();
    drop(c);
    let mut c = d.connect().await;
    until_unrooted(&mut c, &shared).await;
    let (log, r) = c
        .call_logged(&gc(GcAction::DeleteDead, None, u64::MAX))
        .await;
    let Response::Gc(r) = r.unwrap() else {
        panic!()
    };
    let lines = log
        .lines()
        .filter(|l| !l.contains(d.store_dir.as_str()))
        .map(str::to_owned)
        .collect();
    (d, lines, r.bytes_freed, r.paths.len())
}

/// Decision 42 (j): dead paths go to the trash, which empties in the
/// background; the run's answer is the same as without it, hard links
/// and `.links` cleanup included.
#[tokio::test(flavor = "multi_thread")]
async fn trash_changes_no_answer_and_empties() {
    let (plain, plain_lines, plain_bytes, plain_n) = optimised_gc("gc-trash = false\n").await;
    let (d, lines, bytes, n) = optimised_gc("").await;
    assert_eq!((n, bytes), (plain_n, plain_bytes));
    assert_eq!(n, 6);
    assert!(bytes > 0);
    assert_eq!(lines, plain_lines);
    assert!(
        lines.iter().any(|l| l.starts_with("note: hard linking")),
        "{lines:?}"
    );
    until_trash_empty(&d).await;
    assert!(trash_entries(&plain).is_empty() && !trash_dir(&plain).exists());
    let links: Vec<_> = std::fs::read_dir(d.root().join("store/.links"))
        .unwrap()
        .collect();
    assert!(links.is_empty(), "unused links left: {links:?}");
}

/// A crash while the trash holds paths (here: right after a GC replied,
/// and a half-unlinked tree a crash left earlier): nothing in it is ever
/// valid, and the restarted daemon unlinks it.
#[tokio::test(flavor = "multi_thread")]
async fn trash_left_by_a_crash_is_unlinked_at_start() {
    use std::os::unix::fs::PermissionsExt;

    let mut d = Daemon::start(&["--force-trusted"], "");
    let mut c = d.connect().await;
    let live = add_text(&mut c, "live", "live", &[]).await;
    let link = d.root().join("result");
    c.call(&Request::AddPermRoot(AddPermRootRequest {
        path: live.clone(),
        gc_root: link.to_string_lossy().into_owned(),
    }))
    .await
    .unwrap();
    let mut dead = Vec::new();
    for i in 0..20 {
        dead.push(add_text(&mut c, &format!("dead{i}"), &"d".repeat(10_000 + i), &[]).await);
    }
    drop(c);
    let mut c = d.connect().await;
    until_unrooted(&mut c, &dead[0]).await;
    // A leftover of an earlier crash: a read-only tree, partly unlinked.
    let left = trash_dir(&d).join("1.leftover-tree");
    std::fs::create_dir_all(left.join("sub")).unwrap();
    std::fs::write(left.join("sub/f"), b"x").unwrap();
    std::fs::set_permissions(left.join("sub"), std::fs::Permissions::from_mode(0o555)).unwrap();
    std::fs::set_permissions(&left, std::fs::Permissions::from_mode(0o555)).unwrap();

    let r = collect(&mut c, &gc(GcAction::DeleteDead, None, u64::MAX)).await;
    assert_eq!(r.paths.len(), dead.len(), "{r:?}");
    drop(c);
    d.crash_and_restart(&["--force-trusted"]);
    let mut c = d.connect().await;
    for p in &dead {
        assert!(!c.is_valid(p).await, "{p} valid after the crash");
        assert!(!on_disk(&d, p), "{p} back in the store dir");
    }
    assert!(c.is_valid(&live).await && on_disk(&d, &live));
    until_trash_empty(&d).await;
    // The store is consistent: nothing more is dead, nothing is missing.
    let r = collect(&mut c, &gc(GcAction::ReturnDead, None, u64::MAX)).await;
    assert!(r.paths.is_empty(), "{r:?}");
}

/// Decision 42 (j) with a C++ store user (coexistence): a client that
/// temp-roots a dead path through `gc-socket` while the GC runs (the C++
/// protocol: `gc.lock` is taken, so the root goes over the socket and is
/// acknowledged) keeps it valid and in the store dir; the rest goes to the
/// trash, and nothing in the trash is ever valid.
#[tokio::test(flavor = "multi_thread")]
async fn trash_with_a_cpp_client_rooting_during_the_gc() {
    use ekabuild_gc::TempRootsClient;

    let d = Arc::new(Daemon::start(
        &["--force-trusted"],
        "use-roots-daemon = true\n",
    ));
    let (armed, stalled) = stalling_roots_daemon(&d);
    let mut c = d.connect().await;
    let keep = add_text(&mut c, "keep", &"k".repeat(5000), &[]).await;
    let gone = add_text(&mut c, "gone", &"g".repeat(5000), &[]).await;
    drop(c);
    let mut q = d.connect().await;
    until_unrooted(&mut q, &keep).await;

    armed.store(true, Ordering::SeqCst);
    let collector = {
        let d = Arc::clone(&d);
        tokio::spawn(async move {
            let mut g = d.connect().await;
            collect(&mut g, &gc(GcAction::DeleteDead, None, u64::MAX)).await
        })
    };
    let gc_conn =
        tokio::task::spawn_blocking(move || stalled.recv_timeout(Duration::from_secs(30)).unwrap())
            .await
            .unwrap();
    let state = d.root().join("var/nix");
    let (store_dir, k) = (d.store_dir.clone(), keep.clone());
    let client = tokio::task::spawn_blocking(move || {
        let mut client = TempRootsClient::create(
            store_dir,
            &state.join("temproots"),
            &state.join("gc.lock"),
            &state.join("gc-socket/socket"),
        )
        .unwrap();
        client.add(&[k]).unwrap();
        client
    })
    .await
    .unwrap();
    drop(gc_conn);
    let res = names(&d, &collector.await.unwrap());
    assert!(res.contains(gone.base_name()), "{res:?}");
    assert!(!res.contains(keep.base_name()), "{res:?}");
    assert!(q.is_valid(&keep).await && on_disk(&d, &keep));
    assert!(!q.is_valid(&gone).await && !on_disk(&d, &gone));
    assert!(
        trash_entries(&d)
            .iter()
            .all(|e| !e.ends_with(keep.base_name())),
        "the rooted path is in the trash"
    );
    until_trash_empty(&d).await;
    drop(client);
}

/// In coexistence `guest` the C++ daemon collects garbage, and ekabuildd
/// never uses the trash; leftovers in its state dir (from an earlier owner
/// run) are still unlinked at start.
#[tokio::test(flavor = "multi_thread")]
async fn guest_unlinks_trash_leftovers_and_refuses_gc() {
    let base = ekabuild_store::testutil::TestDir::new().unwrap();
    let rel = base.path().canonicalize().unwrap().join("rel");
    std::fs::create_dir_all(rel.join("nix/store")).unwrap();
    let trash = rel.join("nix/var/nix/ekabuild/gc-trash");
    std::fs::create_dir_all(trash.join("1.left/sub")).unwrap();
    std::fs::write(trash.join("1.left/sub/f"), b"x").unwrap();
    let d = Daemon::start(
        &["--coexistence", "guest", "--store", rel.to_str().unwrap()],
        "",
    );
    let t0 = Instant::now();
    while std::fs::read_dir(&trash).unwrap().next().is_some() {
        assert!(t0.elapsed() < Duration::from_secs(30), "leftovers stay");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut c = d.connect().await;
    let e = c
        .call(&gc(GcAction::DeleteDead, None, u64::MAX))
        .await
        .unwrap_err();
    assert!(e.msg.contains("coexistence mode 'guest'"), "{}", e.msg);
}

/// Names (without hash) of a GC's paths.
fn bare_names(r: &GcResults) -> Vec<String> {
    let mut v: Vec<String> = r
        .paths
        .iter()
        .map(|p| p.rsplit('/').next().unwrap()[33..].to_owned())
        .collect();
    v.sort();
    v
}

/// One store, GC'd with `gc-mark = conf`: every action's answer, and the
/// deletion order (from the client's `deleting` lines). The store is
/// relocated with the same logical store dir each time, so paths (and the
/// orders that follow from them) are the same.
async fn mark_answers(conf: &str) -> Vec<(Vec<String>, u64)> {
    let base = ekabuild_store::testutil::TestDir::new().unwrap();
    let rel = base.path().canonicalize().unwrap().join("rel");
    std::fs::create_dir_all(rel.join("nix/store")).unwrap();
    let logical = "/ekabuild-gc-test/store";
    let mut d = Daemon::start(
        &[
            "--force-trusted",
            "--store",
            &format!("{}?store={logical}", rel.display()),
        ],
        conf,
    );
    d.store_dir = ekabuild_core::StoreDir::new(logical);
    let mut c = d.connect().await;
    // A rooted chain with shared dependencies, dead chains, a dead path
    // referencing a live one, and a dead diamond.
    let base = add_text(&mut c, "base", "base", &[]).await;
    let lib = add_text(&mut c, "lib", "lib", &[&base]).await;
    let app = add_text(&mut c, "app", "app", &[&lib, &base]).await;
    let old = add_text(&mut c, "old-app", &"o".repeat(3000), &[&lib]).await;
    let _older = add_text(&mut c, "older-app", &"p".repeat(2000), &[&old]).await;
    let x = add_text(&mut c, "x", &"x".repeat(1000), &[]).await;
    let y = add_text(&mut c, "y", &"y".repeat(1100), &[&x]).await;
    let z = add_text(&mut c, "z", &"z".repeat(1200), &[&x]).await;
    add_text(&mut c, "top", &"t".repeat(1300), &[&y, &z]).await;
    let link = d.root().join("result");
    c.call(&Request::AddPermRoot(AddPermRootRequest {
        path: app.clone(),
        gc_root: link.to_string_lossy().into_owned(),
    }))
    .await
    .unwrap();
    drop(c);
    let mut c = d.connect().await;
    until_unrooted(&mut c, &x).await;
    let mut out = Vec::new();
    for (action, max) in [
        (GcAction::ReturnLive, u64::MAX),
        (GcAction::ReturnDead, u64::MAX),
        (GcAction::DeleteDead, 2500),
        (GcAction::DeleteDead, u64::MAX),
    ] {
        let (log, r) = c.call_logged(&gc(action, None, max)).await;
        let Response::Gc(r) = r.unwrap() else {
            panic!()
        };
        let order: Vec<String> = log
            .lines()
            .filter_map(|l| l.strip_prefix("deleting '"))
            .map(|p| p.trim_end_matches('\'').to_owned())
            .collect();
        out.push((bare_names(&r), r.bytes_freed));
        out.push((order, 0));
    }
    out
}

/// Decision 42 (j), concern 13: the in-memory mark (the DB snapshot of
/// `Store::gc_graph`) answers as the per-path walk through the daemon.
#[tokio::test(flavor = "multi_thread")]
async fn mark_strategies_agree_through_the_daemon() {
    let walk = mark_answers("gc-mark = walk\n").await;
    let memory = mark_answers("gc-mark = memory\n").await;
    assert_eq!(memory, walk);
    // ReturnLive lists the rooted closure, ReturnDead the six dead paths.
    assert_eq!(walk[0].0, ["app", "base", "lib"]);
    assert_eq!(walk[2].0.len(), 6, "{:?}", walk[2]);
}

/// Adds `n` dead paths (their session ends) and returns them.
async fn dead_paths(d: &Daemon, n: usize) -> Vec<StorePath> {
    let mut c = d.connect().await;
    let mut v = Vec::new();
    for i in 0..n {
        v.push(add_text(&mut c, &format!("dead{i}"), &format!("dead {i}"), &[]).await);
    }
    drop(c);
    let mut q = d.connect().await;
    until_unrooted(&mut q, &v[0]).await;
    v
}

/// `gc-retention-period` (Decision 42 (j)): just-registered dead paths
/// are kept by every whole-store action, and `nix-store --delete` still
/// deletes them. Last uses persist in `<ekabuild state>/gc-last-use`.
#[tokio::test(flavor = "multi_thread")]
async fn retention_period_keeps_recent_paths() {
    let d = Daemon::start(&["--force-trusted"], "gc-retention-period = 1h\n");
    let dead = dead_paths(&d, 3).await;
    let mut c = d.connect().await;
    let r = collect(&mut c, &gc(GcAction::ReturnDead, None, u64::MAX)).await;
    assert!(r.paths.is_empty(), "{r:?}");
    let (log, r) = c
        .call_logged(&gc(GcAction::DeleteDead, None, u64::MAX))
        .await;
    let Response::Gc(r) = r.unwrap() else {
        panic!()
    };
    assert!(r.paths.is_empty(), "{r:?}");
    assert!(
        log.contains("keeping 3 dead paths by the retention policy"),
        "{log}"
    );
    let r = collect(
        &mut c,
        &gc(GcAction::DeleteSpecific, Some(&[&dead[0]]), u64::MAX),
    )
    .await;
    assert_eq!(names(&d, &r), [dead[0].to_string()].into());
    let uses = std::fs::read_to_string(d.root().join("var/nix/ekabuild/gc-last-use")).unwrap();
    assert!(uses.contains(dead[1].hash_part()), "{uses}");
    assert!(!uses.contains(dead[0].hash_part()), "deleted: forgotten");

    // Without the policy, they go.
    let plain = Daemon::start(&["--force-trusted"], "");
    let dead = dead_paths(&plain, 3).await;
    let mut c = plain.connect().await;
    let r = collect(&mut c, &gc(GcAction::DeleteDead, None, u64::MAX)).await;
    assert_eq!(r.paths.len(), dead.len(), "{r:?}");
}

/// `gc-retention-unsubstitutable`: with no substituter nothing can give a
/// dead path back (Decision 31: nor the cold tier), so it stays; with one
/// configured, paths with CAS content go to the cold tier and are deleted.
#[tokio::test(flavor = "multi_thread")]
async fn retention_unsubstitutable_follows_the_cold_tier() {
    let d = Daemon::start(
        &["--force-trusted"],
        "gc-retention-unsubstitutable = true\n",
    );
    dead_paths(&d, 2).await;
    let mut c = d.connect().await;
    let r = collect(&mut c, &gc(GcAction::DeleteDead, None, u64::MAX)).await;
    assert!(r.paths.is_empty(), "{r:?}");

    let cache = ekabuild_store::testutil::TestDir::new().unwrap();
    let conf = format!(
        "gc-retention-unsubstitutable = true\nsubstituters = file://{}\n",
        cache.path().display()
    );
    let d = Daemon::start(&["--force-trusted"], &conf);
    let dead = dead_paths(&d, 2).await;
    let mut c = d.connect().await;
    let r = collect(&mut c, &gc(GcAction::DeleteDead, None, u64::MAX)).await;
    assert_eq!(r.paths.len(), dead.len(), "{r:?}");
    // ... and the cold tier gives them back.
    let Response::PathSet(back) = c
        .call(&Request::QuerySubstitutablePaths(
            dead.iter().cloned().collect(),
        ))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(back.len(), dead.len(), "{back:?}");
}

/// Determinate's `CollectGarbage` activity (concern 423, as
/// `det:src/libstore/gc.cc`): level Debug, `nix.gc.dry_run` at its start,
/// and the progress result (`alive_paths`, `deleted_paths`, `freed_bytes`
/// when deleting). None for an empty `DeleteSpecific`, or for a client
/// without the features.
#[tokio::test(flavor = "multi_thread")]
async fn gc_named_activity_as_determinate() {
    use ekabuild_wire::daemon::{Field, StderrMessage, Verbosity};
    use ekabuild_wire::version::{FEATURE_NAMED_ACTIVITIES, FEATURE_STRINGLY_RESULTS};
    let d = Daemon::start(&["--force-trusted"], "");
    let det =
        WorkerVersion::latest().with_features([FEATURE_NAMED_ACTIVITIES, FEATURE_STRINGLY_RESULTS]);
    // One dead path, added on a connection that is gone (no temp root).
    {
        let mut a = d.connect().await;
        let nar = file_nar(b"dead\n", false);
        a.call_framed(&nar_req(info_for(input_addressed("dead"), &nar)), &nar)
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut c = d.connect_with(&det).await;

    async fn run(c: &mut Client, req: &Request) -> Vec<StderrMessage> {
        c.send(req).await;
        let (msgs, err) = c.messages().await;
        assert!(err.is_none(), "{err:?}");
        let r = Response::read(
            req.op(),
            &c.ctx,
            &mut c.r,
            ekabuild_wire::aio::ReadLimits::default(),
        )
        .await
        .unwrap();
        assert!(matches!(r, Response::Gc(_)), "{r:?}");
        msgs
    }

    let msgs = run(&mut c, &gc(GcAction::DeleteDead, None, u64::MAX)).await;
    let start = msgs
        .iter()
        .find_map(|m| match m {
            StderrMessage::StartActivityStringly {
                level,
                name,
                text,
                metadata,
                ..
            } => Some((*level, name.clone(), text.clone(), metadata.clone())),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no named activity: {msgs:?}"));
    assert_eq!(
        start,
        (
            Verbosity::Debug,
            "CollectGarbage".to_owned(),
            String::new(),
            vec![("nix.gc.dry_run".to_owned(), Field::Int(0))]
        )
    );
    let result: Vec<_> = msgs
        .iter()
        .filter_map(|m| match m {
            StderrMessage::ResultStringly { metadata, .. } => Some(metadata.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(result.len(), 1, "{msgs:?}");
    let keys: Vec<&str> = result[0].iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "nix.gc.alive_paths",
            "nix.gc.deleted_paths",
            "nix.gc.freed_bytes"
        ]
    );
    assert!(
        matches!(result[0][1].1, Field::Int(n) if n >= 1),
        "{result:?}"
    );

    // A dry run reports `dead_paths`; an empty DeleteSpecific nothing.
    let msgs = run(&mut c, &gc(GcAction::ReturnDead, None, u64::MAX)).await;
    assert!(
        msgs.iter().any(|m| matches!(m,
        StderrMessage::StartActivityStringly { metadata, .. }
            if metadata == &[("nix.gc.dry_run".to_owned(), Field::Int(1))])),
        "{msgs:?}"
    );
    let msgs = run(&mut c, &gc(GcAction::DeleteSpecific, Some(&[]), u64::MAX)).await;
    assert!(
        !msgs
            .iter()
            .any(|m| matches!(m, StderrMessage::StartActivityStringly { .. })),
        "{msgs:?}"
    );

    // A stock client sees no named activity.
    let mut plain = d.connect().await;
    let msgs = run(&mut plain, &gc(GcAction::ReturnDead, None, u64::MAX)).await;
    assert!(
        !msgs
            .iter()
            .any(|m| matches!(m, StderrMessage::StartActivityStringly { .. })),
        "{msgs:?}"
    );
}
