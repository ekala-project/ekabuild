//! Streamed, resumable CAS transfers against the real daemon side
//! (`docs/m6-design.md` §6, M6 WP3): a [`Session`](crate::session::Session)
//! over a relocated store, with [`StoreSink`] committing windows and
//! [`StoreSource`] streaming records; and the receiver's crash safety
//! with the store's power-loss harness (SIGKILL mid-stream; on odd
//! iterations also cut packs and WAL back to random lengths at or above
//! their durable extents; reopen): the store is consistent, every object
//! it lists reads back verified, after a plain kill **and after a power
//! loss** every window the receiver committed (and acknowledged) survives
//! (windows are committed durably, concern 167 (a)), and a resumed push
//! sends only what is missing, nothing acknowledged. The session test
//! also pushes with commit acks (`ekabuild-cas-stream-ack-1`) and without.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../ekabuild-wire/tests/cas_common/mod.rs"]
mod common;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{MapSink, Rng, Spawn, TestLink, objects};
use ekabuild_config::{DaemonSettings, NixPaths};
use ekabuild_store::check::check_invariants;
use ekabuild_store::powerloss::simulate_power_loss;
use ekabuild_store::{Store, StoreConfig};
use ekabuild_wire::cas::{self as wcas, CommitWindow, ObjectKey};
use ekabuild_wire::client::cas::{
    PackSink, PackSource, ResumeOptions, fetch_resumable, push_resumable,
};
use ekabuild_wire::daemon::{ServerConfig, ServerConnection, serve_connection};

use super::{StoreSink, key_of};
use crate::session::Session;
use crate::state::Daemon;

fn daemon(dir: &Path) -> Arc<Daemon> {
    std::fs::create_dir_all(dir.join("conf")).unwrap();
    let mut paths = NixPaths::from_vars(|_| None).unwrap();
    paths.relocate(&dir.join("home"), &BTreeMap::new()).unwrap();
    for d in [
        paths.real_store_dir.clone().unwrap(),
        paths.ekabuild_state_dir.clone(),
        paths.ekabuild_state_dir.join("tmp"),
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    let store = Store::open(&paths.ekabuild_state_dir, StoreConfig::isolated()).unwrap();
    let settings = DaemonSettings {
        substituters: Vec::new(),
        ..DaemonSettings::default()
    };
    let subst = crate::subst::SubstPool::new(&settings, paths.store_dir.clone());
    let tmp = paths.ekabuild_state_dir.join("tmp");
    Arc::new(Daemon::new(store, paths, settings, tmp, subst))
}

/// Sessions of `d`, as `ekabuildd` serves them (trusted).
fn sessions(d: &Arc<Daemon>) -> Spawn {
    let d = Arc::clone(d);
    Arc::new(move |s, feats| {
        let d = Arc::clone(&d);
        tokio::spawn(async move {
            let (r, w) = tokio::io::split(s);
            let mut cfg = ServerConfig::new(true);
            cfg.store_dir = d.store_dir().clone();
            cfg.version = cfg.version.clone().with_features(feats);
            let Ok(conn) = ServerConnection::handshake(r, w, cfg).await else {
                return;
            };
            let mut session = Session::new(d);
            let _ = serve_connection(conn, &mut session).await;
        })
    })
}

struct Records(HashMap<ObjectKey, Vec<u8>>);

impl PackSource for Records {
    fn pack(&self, keys: Vec<ObjectKey>) -> wcas::BoxFuture<'static, Result<Vec<u8>, String>> {
        let mut b = ekacas::pack::PackBuilder::published();
        for k in &keys {
            b.push_bytes(&self.0[k]);
        }
        let p = b.finish();
        Box::pin(async move { Ok(p) })
    }
}

fn read_back(store: &ekabuild_store::objects::ObjectStore, k: &ObjectKey) -> Option<Vec<u8>> {
    let (kind, digest) = key_of(k).unwrap();
    store.read_record(digest, kind).ok()
}

#[tokio::test]
async fn daemon_streams_resume_and_fall_back() {
    let tmp = tempfile::tempdir().unwrap();
    let d = daemon(tmp.path());
    let objs = objects(21, 1500);
    let size: u64 = objs.iter().map(|o| o.1.len() as u64).sum();
    let mut keys: Vec<ObjectKey> = objs.iter().map(|o| o.0).collect();
    keys.sort();
    let src: Arc<dyn PackSource> = Arc::new(Records(objs.iter().cloned().collect()));

    // Push with two cuts: everything arrives, verified and committed.
    let mut link = TestLink::with_server(sessions(&d), vec![size / 3, size / 3], true, true).await;
    let r = push_resumable(&mut link, &keys, &src, &ResumeOptions::default())
        .await
        .unwrap();
    assert!(r.streamed);
    assert!(r.resumes >= 1);
    for (k, rec) in &objs {
        assert_eq!(read_back(d.store.objects(), k).as_ref(), Some(rec));
    }

    // The daemon acknowledges its durable commits to a sender that asked
    // (here the end-of-stream commit: all of them), and to no other.
    for (client, acked) in [
        (common::features(true), true),
        (common::features_without_acks(), false),
    ] {
        let tmp2 = tempfile::tempdir().unwrap();
        let d2 = daemon(tmp2.path());
        let mut link =
            TestLink::with_features(sessions(&d2), vec![], common::features(true), client).await;
        assert_eq!(link.client_mut().has_cas_stream_ack(), acked);
        let r = push_resumable(&mut link, &keys, &src, &ResumeOptions::default())
            .await
            .unwrap();
        assert_eq!(r.acked, if acked { keys.len() as u64 } else { 0 });
        for (k, rec) in &objs {
            assert_eq!(read_back(d2.store.objects(), k).as_ref(), Some(rec));
        }
        let _ = ekabuild_store::make_tree_writable(tmp2.path());
    }

    // Fetch them back with cuts, then without the stream feature.
    for (budgets, stream) in [(vec![size / 4, size / 4], true), (vec![], false)] {
        let mut link = TestLink::with_server(sessions(&d), budgets, stream, true).await;
        let sink = Arc::new(MapSink::default());
        let dyn_sink: Arc<dyn PackSink> = sink.clone();
        let r = fetch_resumable(&mut link, &keys, &dyn_sink, &ResumeOptions::default())
            .await
            .unwrap();
        assert_eq!(r.streamed, stream);
        let have = sink.have.lock().unwrap();
        for (k, rec) in &objs {
            assert_eq!(have.get(k), Some(rec));
        }
    }

    // A key the daemon lacks is reported absent in the stream; the fetch
    // fails cleanly.
    let mut link = TestLink::with_server(sessions(&d), vec![], true, true).await;
    let sink: Arc<dyn PackSink> = Arc::new(MapSink::default());
    let e = fetch_resumable(&mut link, &[[1u8; 33]], &sink, &ResumeOptions::default())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("no longer has"), "{e}");
    let _ = ekabuild_store::make_tree_writable(tmp.path());
}

// ---------------------------------------------------------------------
// Power loss

const CHILD_ENV: &str = "EKABUILD_CAS_PUSH_POWERLOSS_CHILD";
const SEED_ENV: &str = "EKABUILD_CAS_PUSH_POWERLOSS_SEED";
/// Records per child stream, and the window (small, so a stream has many).
const RECORDS: usize = 2500;
const WINDOW: u64 = 512 << 10;

fn config(dir: &Path) -> StoreConfig {
    StoreConfig::isolated()
        .with_pack_target_size(4 << 20)
        .with_sync_log(dir.join("state/sync-log"))
}

fn acked_file(dir: &Path, seed: u64) -> PathBuf {
    dir.join(format!("acked-{seed}"))
}

fn hex(k: &ObjectKey) -> String {
    k.iter().map(|b| format!("{b:02x}")).collect()
}

/// The child: receive a pushed stream of `RECORDS` objects into the store,
/// noting the keys of every committed window, then wait to be killed.
#[test]
fn push_powerloss_child() {
    let Ok(dir) = std::env::var(CHILD_ENV) else {
        return; // Only runs when spawned by `push_stream_survives_power_loss`.
    };
    let dir = PathBuf::from(dir);
    let seed: u64 = std::env::var(SEED_ENV).unwrap().parse().unwrap();
    let store = Arc::new(Store::open(dir.join("state"), config(&dir)).unwrap());
    let mut body = Vec::new();
    for (_, rec) in objects(seed, RECORDS) {
        wcas::encode_record_entry(&mut body, &rec);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut sink = StoreSink::new(Arc::clone(&store));
        let acked = acked_file(&dir, seed);
        let mut all = String::new();
        sink.on_commit = Some(Box::new(move |keys| {
            for k in keys {
                all.push_str(&hex(k));
                all.push('\n');
            }
            let tmp = acked.with_extension("tmp");
            std::fs::write(&tmp, &all).unwrap();
            std::fs::rename(&tmp, &acked).unwrap();
        }));
        // The stream arrives slowly, so the kill lands mid-stream.
        let (mut tx, mut rx) = tokio::io::duplex(64 << 10);
        let feed = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            for piece in body.chunks(32 << 10) {
                tx.write_all(piece).await.unwrap();
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        let window = CommitWindow::new(WINDOW, Duration::from_secs(3600));
        wcas::receive_push(&mut rx, &mut sink, window)
            .await
            .unwrap();
        feed.await.unwrap();
    });
    std::fs::write(dir.join(format!("done-{seed}")), b"").unwrap();
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

#[test]
fn push_stream_survives_power_loss() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let dir = tmp.path().to_path_buf();
    let exe = std::env::current_exe().unwrap();
    let mut rng = Rng(0x5eed);
    let mut noted = 0;
    for iter in 0..6u64 {
        let seed = 100 + iter;
        let min_keys = 1 + rng.next() % 1500;
        let mut cmd = Command::new(&exe);
        cmd.args([
            "cas_ops::stream_tests::push_powerloss_child",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, &dir)
        .env(SEED_ENV, seed.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
        let mut child = ekabuild_store::testutil::KillOnDrop(cmd.spawn().unwrap());
        let read_acked = || {
            std::fs::read_to_string(acked_file(&dir, seed))
                .map(|s| s.lines().map(str::to_owned).collect::<Vec<_>>())
                .unwrap_or_default()
        };
        let deadline = Instant::now() + Duration::from_secs(120);
        while (read_acked().len() as u64) < min_keys && !dir.join(format!("done-{seed}")).exists() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "iteration {iter}: the child exited"
            );
            assert!(Instant::now() < deadline, "iteration {iter}: no progress");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(rng.next() % 40));
        child.0.kill().unwrap();
        let _ = child.0.wait();
        let acked = read_acked();

        let power_loss = iter % 2 == 1;
        let what = if power_loss {
            let r =
                simulate_power_loss(&dir.join("state"), &dir.join("state/sync-log"), &mut || {
                    rng.next()
                })
                .unwrap();
            let lost: Vec<u64> = r.packs.iter().map(|t| t.lost()).collect();
            // The harness ran on noted extents (with durable windows the
            // receiver leaves little or nothing unsynced to cut).
            noted += usize::from(
                r.packs.iter().any(|t| t.durable.is_some())
                    && r.wal.as_ref().is_some_and(|w| w.durable.is_some()),
            );
            format!(
                "packs cut {lost:?}, WAL {:?}",
                r.wal.as_ref().map(|w| w.lost())
            )
        } else {
            "killed only".to_owned()
        };

        let store = Arc::new(Store::open(dir.join("state"), config(&dir)).unwrap());
        let rec = store.recovery_on_open();
        assert!(!rec.repaired(), "iteration {iter}: {rec:?}");
        let c = check_invariants(&store, None).unwrap();
        assert!(c.is_clean(), "iteration {iter}: {:?}", c.problems);

        let objs = objects(seed, RECORDS);
        let by_hex: HashMap<String, &(ObjectKey, Vec<u8>)> =
            objs.iter().map(|o| (hex(&o.0), o)).collect();
        // Whatever the store lists reads back verified.
        let mut present = 0;
        for (k, rec) in &objs {
            let (kind, digest) = key_of(k).unwrap();
            if store.objects().contains(digest, kind).unwrap() {
                assert_eq!(
                    read_back(store.objects(), k).as_ref(),
                    Some(rec),
                    "iteration {iter}: a listed object does not read back"
                );
                present += 1;
            }
        }
        // After a plain kill and after a power loss alike, every window
        // the receiver committed (and would have acknowledged) survived:
        // windows are committed durably (concern 167 (a)).
        let mut acked_lost = 0;
        for h in &acked {
            let (k, rec) = by_hex[h];
            if read_back(store.objects(), k).as_ref() != Some(rec) {
                acked_lost += 1;
            }
        }
        assert_eq!(
            acked_lost, 0,
            "iteration {iter} ({what}): an acknowledged object was lost"
        );
        assert!(present >= acked.len());
        // Resume: only what is missing is sent again, and all arrives.
        let missing: Vec<&(ObjectKey, Vec<u8>)> = objs
            .iter()
            .filter(|(k, _)| {
                let (kind, digest) = key_of(k).unwrap();
                !store.objects().contains(digest, kind).unwrap()
            })
            .collect();
        assert_eq!(missing.len(), RECORDS - present, "iteration {iter}");
        // Nothing before the last acknowledgement is sent again.
        let acked_set: std::collections::HashSet<&String> = acked.iter().collect();
        assert!(
            missing.iter().all(|(k, _)| !acked_set.contains(&hex(k))),
            "iteration {iter}: an acknowledged object would be re-sent"
        );
        let mut body = Vec::new();
        for (_, r) in &missing {
            wcas::encode_record_entry(&mut body, r);
        }
        let rt = tokio::runtime::Runtime::new().unwrap();
        let sum = rt.block_on(async {
            let mut sink = StoreSink::new(Arc::clone(&store));
            wcas::receive_push(&mut &body[..], &mut sink, CommitWindow::default())
                .await
                .unwrap()
        });
        assert_eq!(sum.received as usize, missing.len());
        for (k, rec) in &objs {
            assert_eq!(read_back(store.objects(), k).as_ref(), Some(rec));
        }
        eprintln!(
            "push power-loss iteration {iter}: {} committed before the kill \
             ({acked_lost} of them lost), {} re-sent; {what}",
            acked.len(),
            missing.len(),
        );
    }
    assert!(noted > 0, "the power loss never saw a durable-extent note");
    let _ = ekabuild_store::make_tree_writable(&dir);
}
