//! M7a per-build subuids through the daemon (`build-uid-broker = subuid`,
//! `docs/m7-design.md` §2.2): two concurrent sandboxed builds run as two
//! distinct subordinate uids (seen from outside in `/proc/<pid>/status`),
//! and their outputs end up owned by the daemon's uid.
//!
//! Uses this host's `newuidmap` and the current user's `/etc/subuid` range
//! (`build-userns-spawn = true`); skipped with a message where they are
//! missing (the WP5 `uid-isolation` VM test covers that). Never edits
//! `/etc/subuid`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::*;
use ekabuild_core::derivation::{
    Derivation, DerivationInputs, DerivationOutput, ExperimentalFeatures, MaskedHashCache, Masker,
};
use ekabuild_core::{BuildOutcome, DerivedPath, OutputsSpec, StoreDir, StorePath};
use ekabuild_wire::daemon::{AddTextToStoreRequest, BuildPathsRequest, Request, Response};
use ekabuild_wire::worker::BuildMode;

fn store_tool(name: &str) -> Option<String> {
    std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .map(|d| Path::new(d).join(name))
        .find(|p| p.exists())
        .and_then(|p| p.canonicalize().ok())
        .filter(|p| p.starts_with("/nix/store/"))
        .map(|p| p.to_string_lossy().into_owned())
}

fn first_range(file: &str, name: &str, id: u32) -> Option<(u32, u32)> {
    std::fs::read_to_string(file).ok()?.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() == 3 && (f[0] == name || f[0].parse::<u32>().ok() == Some(id)))
            .then(|| Some((f[1].parse().ok()?, f[2].parse().ok()?)))
            .flatten()
    })
}

/// `(sh, sleep, subuid range)`, or `None` with a SKIPPED line.
fn usable() -> Option<(String, String, (u32, u32))> {
    let skip = |why: &str| {
        eprintln!("SKIPPED: {why}; the WP5 `uid-isolation` VM test covers per-build subuids");
        None
    };
    let (Some(sh), Some(sleep)) = (store_tool("sh"), store_tool("sleep")) else {
        return skip("sh and sleep are not in /nix/store");
    };
    let helper = Path::new(env!("CARGO_BIN_EXE_ekabuildd")).with_file_name("ekabuild-sandbox");
    let probe = ekabuild_sandbox::probe::KernelProbe::run(&helper);
    if !probe.sandbox_available() {
        return skip(&format!("no namespace sandbox: {:?}", probe.problems()));
    }
    if ekabuild_sandbox::userns::find_tool("newuidmap").is_none()
        || ekabuild_sandbox::userns::find_tool("newgidmap").is_none()
    {
        return skip("newuidmap/newgidmap not found");
    }
    if ekabuild_sandbox::userns::no_new_privs() {
        return skip("this process has NoNewPrivs, so newuidmap cannot work");
    }
    let uid = rustix::process::getuid().as_raw();
    let name = std::env::var("USER").unwrap_or_default();
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let name = passwd
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() > 2 && f[2].parse::<u32>().ok() == Some(uid)).then(|| f[0].to_owned())
        })
        .unwrap_or(name);
    let (Some(r), Some(_)) = (
        first_range("/etc/subuid", &name, uid),
        first_range("/etc/subgid", &name, uid),
    ) else {
        return skip(&format!("no /etc/subuid and /etc/subgid range for {name}"));
    };
    Some((sh, sleep, r))
}

/// A build root for subuid builds, as `build-dir = …` (and the directory,
/// removed on drop). Like upstream with build users, ekabuildd refuses one
/// with a world-writable ancestor such as `/tmp` (1777), where the daemons'
/// own test directories are (concern 290), so it lives under Cargo's
/// target tmp dir. `None` (skipped, with a message) if that is below a
/// world-writable directory too.
fn build_root() -> Option<(ekabuild_store::testutil::TestDir, String)> {
    let d = ekabuild_store::testutil::TestDir::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    if let Err(e) = ekabuild_build::builddir::check_not_world_writable(d.path()) {
        eprintln!("SKIPPED: no build root without a world-writable ancestor: {e}");
        return None;
    }
    let line = format!("build-dir = {}\n", d.path().display());
    Some((d, line))
}

struct Drvs {
    store_dir: StoreDir,
    cache: MaskedHashCache,
    sh: String,
}

impl Drvs {
    fn make(&self, name: &str, script: &str) -> Derivation {
        self.make_env(name, script, &[])
    }

    fn make_env(&self, name: &str, script: &str, extra: &[(&str, &str)]) -> Derivation {
        let env: BTreeMap<_, _> = [
            ("builder", self.sh.as_str()),
            ("name", name),
            ("system", "x86_64-linux"),
            ("out", ""),
        ]
        .into_iter()
        .chain(extra.iter().copied())
        .map(|(k, v)| (k.as_bytes().into(), v.as_bytes().into()))
        .collect();
        let mut drv = Derivation {
            name: name.to_owned(),
            outputs: BTreeMap::from([("out".to_owned(), DerivationOutput::Deferred)]),
            inputs: DerivationInputs {
                srcs: BTreeSet::new(),
                drvs: BTreeMap::new(),
            },
            platform: b"x86_64-linux".as_slice().into(),
            builder: self.sh.as_bytes().into(),
            args: vec![b"-c".as_slice().into(), script.as_bytes().into()],
            env,
            structured_attrs: None,
        };
        let read = |p: &StorePath| -> Result<Derivation, _> {
            Err(ekabuild_core::derivation::DerivationError::Read(
                p.to_string(),
            ))
        };
        Masker {
            store_dir: &self.store_dir,
            read: &read,
            cache: &self.cache,
            xp: ExperimentalFeatures::default(),
        }
        .fill_in_output_paths(&mut drv)
        .unwrap();
        drv
    }

    async fn add(&self, c: &mut Client, drv: &Derivation) -> StorePath {
        let text = String::from_utf8(drv.to_aterm(&self.store_dir).unwrap()).unwrap();
        let Response::Path(p) = c
            .call(&Request::AddTextToStore(AddTextToStoreRequest {
                name: format!("{}.drv", drv.name),
                text,
                references: drv.inputs.references(),
            }))
            .await
            .unwrap()
        else {
            panic!()
        };
        p
    }
}

fn out_path(drv: &Derivation) -> StorePath {
    let DerivationOutput::InputAddressed { path } = &drv.outputs["out"] else {
        panic!()
    };
    path.clone()
}

/// Host pids whose command line contains `marker`.
fn pids_with(marker: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if let Ok(cmd) = std::fs::read(format!("/proc/{pid}/cmdline"))
            && String::from_utf8_lossy(&cmd).contains(marker)
        {
            out.push(pid);
        }
    }
    out
}

/// The real uid in `/proc/<pid>/status`, seen from this (the init) user
/// namespace.
fn host_uid(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_builds_get_distinct_subuids() {
    let Some((sh, sleep, (base, count))) = usable() else {
        return;
    };
    let Some((_builds, build_dir)) = build_root() else {
        return;
    };
    let me = rustix::process::getuid().as_raw();
    let d = Daemon::start(
        &["--force-trusted"],
        &format!(
            "sandbox = true\nsandbox-fallback = false\nsandbox-paths = /nix/store\nmax-jobs = 2\n\
             build-uid-broker = subuid\nbuild-userns-spawn = true\nbuild-userns-hold = 2\n{build_dir}"
        ),
    );
    let mut c = d.connect().await;
    let drvs = Drvs {
        store_dir: d.store_dir.clone(),
        cache: MaskedHashCache::default(),
        sh,
    };
    let tag = format!("ekabuild-subuid-{}", std::process::id());
    let bin = Path::new(&sleep).parent().unwrap().display().to_string();
    let script = |n: &str| {
        format!(
            "# {tag}-{n}\nPATH={bin}\n\
             mkdir -p $out/sub; echo \"uid=$UID\" > $out/sub/id; echo $out > $out/name\n\
             sleep 3; : {tag}-{n}"
        )
    };
    let a = drvs.make("subuid-a", &script("a"));
    let b = drvs.make("subuid-b", &script("b"));
    let (a_drv, b_drv) = (drvs.add(&mut c, &a).await, drvs.add(&mut c, &b).await);

    // Watch the builders from outside while both run.
    let watch_tag = tag.clone();
    let watcher = std::thread::spawn(move || {
        let mut seen: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(60) {
            for n in ["a", "b"] {
                for pid in pids_with(&format!("{watch_tag}-{n}")) {
                    if let Some(u) = host_uid(pid) {
                        seen.entry(n.to_owned()).or_default().insert(u);
                    }
                }
            }
            if seen.len() == 2 && t0.elapsed() > Duration::from_millis(500) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        seen
    });
    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: [&a_drv, &b_drv]
            .into_iter()
            .map(|p| DerivedPath::built(p.clone(), OutputsSpec::All))
            .collect(),
        mode: BuildMode::Normal,
    });
    c.send(&req).await;
    let (msgs, err) = c.messages().await;
    assert!(err.is_none(), "{err:?} {msgs:?}");
    let Response::KeyedBuildResults(r) = Response::read(
        req.op(),
        &c.ctx,
        &mut c.r,
        ekabuild_wire::aio::ReadLimits::default(),
    )
    .await
    .unwrap() else {
        panic!()
    };
    for res in &r {
        assert!(
            matches!(res.result.outcome, BuildOutcome::Success { .. }),
            "{r:?} {msgs:?}"
        );
    }
    let seen = watcher.join().unwrap();

    // Two distinct slot uids from the subordinate range, never ours.
    let (ua, ub) = (&seen["a"], &seen["b"]);
    assert_eq!(ua.len(), 1, "{seen:?}");
    assert_eq!(ub.len(), 1, "{seen:?}");
    let (ua, ub) = (*ua.first().unwrap(), *ub.first().unwrap());
    assert_ne!(ua, ub, "{seen:?}");
    for u in [ua, ub] {
        assert!(u >= base && u < base + count && u != me, "{u} {seen:?}");
    }

    // The outputs are the daemon's (the builder was 1000 inside).
    for drv in [&a, &b] {
        let out = PathBuf::from(d.store_dir.display(&out_path(drv)));
        for p in [out.clone(), out.join("sub"), out.join("sub/id")] {
            let m = std::fs::symlink_metadata(&p).unwrap();
            assert_eq!(m.uid(), me, "{}", p.display());
        }
        assert_eq!(
            std::fs::read_to_string(out.join("sub/id")).unwrap(),
            "uid=1000\n"
        );
    }
    // The chroots and build dirs are gone: the daemon could delete them.
    let leftovers: Vec<_> = std::fs::read_dir(PathBuf::from(d.store_dir.as_str()))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".chroot"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    let builds = d.root().join("var/nix/builds");
    if let Ok(rd) = std::fs::read_dir(&builds) {
        let left: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        assert!(left.is_empty(), "{left:?}");
    }
}

#[test]
fn subuid_without_a_namespace_source_fails_loudly() {
    if usable().is_none() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    for dir in ["store", "var/nix", "var/log/nix/drvs", "etc"] {
        std::fs::create_dir_all(r.join(dir)).unwrap();
    }
    std::fs::write(
        r.join("etc/nix.conf"),
        "substituters =\nbuild-uid-broker = subuid\n",
    )
    .unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_ekabuildd"))
        .args(["--coexistence", "isolated"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", r)
        .env("NIX_STORE_DIR", r.join("store"))
        .env("NIX_STATE_DIR", r.join("var/nix"))
        .env("NIX_LOG_DIR", r.join("var/log/nix"))
        .env("NIX_CONF_DIR", r.join("etc"))
        .env("NIX_USER_CONF_FILES", "")
        .env("NIX_DAEMON_SOCKET_PATH", r.join("socket"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // It must exit by itself; a daemon that starts anyway is killed.
    let t0 = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if t0.elapsed() > Duration::from_secs(60) {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no build user namespace"), "{err}");
    assert!(!r.join("socket").exists());
}

/// Build `drvs` through `c`; the results and the log messages.
async fn build(
    c: &mut Client,
    drvs: &[&StorePath],
) -> (Vec<ekabuild_core::KeyedBuildResult>, String) {
    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: drvs
            .iter()
            .map(|p| DerivedPath::built((*p).clone(), OutputsSpec::All))
            .collect(),
        mode: BuildMode::Normal,
    });
    c.send(&req).await;
    let (msgs, err) = c.messages().await;
    assert!(err.is_none(), "{err:?} {msgs:?}");
    let Response::KeyedBuildResults(r) = Response::read(
        req.op(),
        &c.ctx,
        &mut c.r,
        ekabuild_wire::aio::ReadLimits::default(),
    )
    .await
    .unwrap() else {
        panic!()
    };
    (r, format!("{msgs:?}"))
}

/// Every entry below `p` (not following symlinks), with `p` itself.
fn walk(p: &Path, out: &mut Vec<PathBuf>) {
    out.push(p.to_owned());
    if std::fs::symlink_metadata(p).unwrap().is_dir() {
        for e in std::fs::read_dir(p).unwrap() {
            walk(&e.unwrap().path(), out);
        }
    }
}

/// WP3: a `uid-range` build is root over 65536 ids of its slot (upstream's
/// `id-test.nix` contract: `uid=0(root) gid=0(root)`), may give files to
/// other ids, and its outputs come back as the daemon's. A `single` daemon
/// refuses it with upstream's kind of message.
#[tokio::test(flavor = "multi_thread")]
async fn uid_range_builds_in_a_wide_slot() {
    let Some((sh, sleep, (base, count))) = usable() else {
        return;
    };
    let me = rustix::process::getuid().as_raw();
    let bin = Path::new(&sleep).parent().unwrap().display().to_string();
    let script = format!(
        "PATH={bin}\n\
         mkdir -p $out/d; echo \"$(id)\" > $out/id; grep nixbld /etc/passwd > $out/passwd\n\
         echo x > $out/d/f; chown 5:7 $out/d/f; chown 65535:65535 $out/d\n\
         touch /etc/written && echo etc=writable >> $out/id\n"
    );
    let features = [("requiredSystemFeatures", "uid-range")];
    let conf = "sandbox = true\nsandbox-fallback = false\nsandbox-paths = /nix/store\n\
                system-features = uid-range\n";
    // `single`: refused, not built with one id.
    let d = Daemon::start(&["--force-trusted"], conf);
    let mut c = d.connect().await;
    let drvs = Drvs {
        store_dir: d.store_dir.clone(),
        cache: MaskedHashCache::default(),
        sh: sh.clone(),
    };
    let drv = drvs.make_env("uid-range-single", &script, &features);
    let p = drvs.add(&mut c, &drv).await;
    let (r, msgs) = build(&mut c, &[&p]).await;
    let BuildOutcome::Failure(f) = &r[0].result.outcome else {
        panic!("{r:?} {msgs}")
    };
    assert!(f.msg.contains("'uid-range' requires"), "{f:?}");
    drop(c);
    drop(d);

    // Wide slots start at the second 65536 ids of the range (concern 239).
    if count < 2 * 65536 {
        eprintln!("SKIPPED: the subordinate range {base}:{count} has no room for a uid-range slot");
        return;
    }
    let Some((_builds, build_dir)) = build_root() else {
        return;
    };
    let d = Daemon::start(
        &["--force-trusted"],
        &format!(
            "{conf}build-uid-broker = subuid\nbuild-userns-spawn = true\nbuild-userns-hold = 0\nbuild-subuid-slots = 4\n{build_dir}"
        ),
    );
    let mut c = d.connect().await;
    let drvs = Drvs {
        store_dir: d.store_dir.clone(),
        cache: MaskedHashCache::default(),
        sh,
    };
    let drv = drvs.make_env("uid-range", &script, &features);
    let p = drvs.add(&mut c, &drv).await;
    let (r, msgs) = build(&mut c, &[&p]).await;
    assert!(
        matches!(r[0].result.outcome, BuildOutcome::Success { .. }),
        "{r:?} {msgs}"
    );
    let out = PathBuf::from(d.store_dir.display(&out_path(&drv)));
    let id = std::fs::read_to_string(out.join("id")).unwrap();
    assert!(id.starts_with("uid=0(root) gid=0(root)"), "{id}");
    assert!(id.contains("etc=writable"), "{id}");
    assert!(
        std::fs::read_to_string(out.join("passwd"))
            .unwrap()
            .starts_with("nixbld:x:0:0:"),
    );
    let mut all = Vec::new();
    walk(&out, &mut all);
    for p in all {
        assert_eq!(
            std::fs::symlink_metadata(&p).unwrap().uid(),
            me,
            "{}",
            p.display()
        );
    }
}

/// WP3: `keep-failed` leaves the failed build's directory to the daemon
/// (handed back from the slot, 0755 at the top), readable and deletable,
/// even where the builder made it unreadable to others.
#[tokio::test(flavor = "multi_thread")]
async fn keep_failed_dirs_are_the_daemons() {
    let Some((sh, sleep, _)) = usable() else {
        return;
    };
    let Some((builds, build_dir)) = build_root() else {
        return;
    };
    let me = rustix::process::getuid().as_raw();
    let d = Daemon::start(
        &["--force-trusted"],
        &format!(
            "sandbox = true\nsandbox-fallback = false\nsandbox-paths = /nix/store\n\
             keep-failed = true\nbuild-uid-broker = subuid\nbuild-userns-spawn = true\nbuild-userns-hold = 0\n\
             {build_dir}"
        ),
    );
    let mut c = d.connect().await;
    let drvs = Drvs {
        store_dir: d.store_dir.clone(),
        cache: MaskedHashCache::default(),
        sh,
    };
    let bin = Path::new(&sleep).parent().unwrap().display().to_string();
    let drv = drvs.make(
        "kept",
        &format!(
            "PATH={bin}\nmkdir -p sub/deep; echo s > sub/deep/f; chmod 700 sub; chmod 400 sub/deep/f\n\
             mkdir $out; echo partial > $out/p; exit 3"
        ),
    );
    let p = drvs.add(&mut c, &drv).await;
    let (r, msgs) = build(&mut c, &[&p]).await;
    assert!(
        matches!(r[0].result.outcome, BuildOutcome::Failure(_)),
        "{r:?}"
    );
    assert!(msgs.contains("keeping build directory"), "{msgs}");
    let kept: Vec<_> = std::fs::read_dir(builds.path())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert_eq!(kept.len(), 1, "{kept:?}");
    let mut all = Vec::new();
    walk(&kept[0], &mut all);
    assert!(all.iter().any(|p| p.ends_with("sub/deep/f")), "{all:?}");
    for p in &all {
        assert_eq!(
            std::fs::symlink_metadata(p).unwrap().uid(),
            me,
            "{}",
            p.display()
        );
    }
    assert_eq!(std::fs::metadata(&kept[0]).unwrap().mode() & 0o777, 0o755);
    // No partial output and no chroot are left.
    assert!(!PathBuf::from(d.store_dir.display(&out_path(&drv))).exists());
    // Deletable by the daemon's uid (`make_writable` for the 0400 file's dir).
    ekabuild_sandbox::chroot::remove_chroot(&kept[0]).unwrap();
}

/// Concern 239: two daemons of this user on two stores (as a socket daemon
/// and a `--stdio` store server of another store) share the subordinate
/// range's slots through the per-user slot locks, so their concurrent
/// builds still run as two distinct uids, though each daemon alone would
/// take its first slot.
#[tokio::test(flavor = "multi_thread")]
async fn two_daemons_never_share_a_slot() {
    let Some((sh, sleep, (base, count))) = usable() else {
        return;
    };
    let Some((_builds, build_dir)) = build_root() else {
        return;
    };
    let conf = format!(
        "sandbox = true\nsandbox-fallback = false\nsandbox-paths = /nix/store\n\
         max-jobs = 1\nbuild-uid-broker = subuid\nbuild-userns-spawn = true\n\
         build-userns-hold = 2\n{build_dir}"
    );
    let (d1, d2) = (
        Daemon::start(&["--force-trusted"], &conf),
        Daemon::start(&["--force-trusted"], &conf),
    );
    let (mut c1, mut c2) = (d1.connect().await, d2.connect().await);
    let tag = format!("ekabuild-two-daemons-{}", std::process::id());
    let bin = Path::new(&sleep).parent().unwrap().display().to_string();
    let script =
        |n: &str| format!("# {tag}-{n}\nPATH={bin}\necho {n} > $out\nsleep 3; : {tag}-{n}");
    let drvs1 = Drvs {
        store_dir: d1.store_dir.clone(),
        cache: MaskedHashCache::default(),
        sh: sh.clone(),
    };
    let drvs2 = Drvs {
        store_dir: d2.store_dir.clone(),
        cache: MaskedHashCache::default(),
        sh,
    };
    let a = drvs1.make("two-daemons-a", &script("a"));
    let b = drvs2.make("two-daemons-b", &script("b"));
    let (a_drv, b_drv) = (drvs1.add(&mut c1, &a).await, drvs2.add(&mut c2, &b).await);

    let watch_tag = tag.clone();
    let watcher = std::thread::spawn(move || {
        let mut seen: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
        let mut locks: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut both = false;
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(60) {
            for n in ["a", "b"] {
                for pid in pids_with(&format!("{watch_tag}-{n}")) {
                    if let Some(u) = host_uid(pid) {
                        seen.entry(n.to_owned()).or_default().insert(u);
                    }
                    // The helper above the builder holds the slot's lock.
                    if let Some(lock) = slot_lock_above(pid) {
                        locks.entry(n.to_owned()).or_default().insert(lock);
                    }
                }
            }
            // Both builders seen alive at once at least once.
            both |= !pids_with(&format!("{watch_tag}-a")).is_empty()
                && !pids_with(&format!("{watch_tag}-b")).is_empty();
            if both && t0.elapsed() > Duration::from_millis(500) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        (seen, locks, both)
    });
    let (one, two) = ([&a_drv], [&b_drv]);
    let ((r1, m1), (r2, m2)) = tokio::join!(build(&mut c1, &one), build(&mut c2, &two));
    for (r, m) in [(&r1, &m1), (&r2, &m2)] {
        assert!(
            r.iter()
                .all(|r| matches!(r.result.outcome, BuildOutcome::Success { .. })),
            "{r:?} {m}"
        );
    }
    let (seen, locks, both) = watcher.join().unwrap();
    assert!(both, "the two builds never ran at the same time: {seen:?}");
    let (ua, ub) = (&seen["a"], &seen["b"]);
    assert_eq!((ua.len(), ub.len()), (1, 1), "{seen:?}");
    let (ua, ub) = (*ua.first().unwrap(), *ub.first().unwrap());
    assert_ne!(ua, ub, "two daemons ran builds in one uid: {seen:?}");
    for (n, u) in [("a", ua), ("b", ub)] {
        assert!(u >= base && u < base + count, "{u} {seen:?}");
        // Narrow slots: `slot-<uid - base>`.
        let want = format!("slot-{}", u - base);
        assert!(
            locks.get(n).is_some_and(|l| l.contains(&want)),
            "{n}: no helper holding {want}: {locks:?}"
        );
    }
}

/// The `slot-<offset>` lock file an ancestor of `pid` below the daemon
/// (the sandbox helper) has open, if any.
fn slot_lock_above(pid: u32) -> Option<String> {
    let mut p = pid;
    for _ in 0..5 {
        let comm = std::fs::read_to_string(format!("/proc/{p}/comm")).ok()?;
        if comm.trim() == "ekabuildd" {
            return None;
        }
        if let Ok(fds) = std::fs::read_dir(format!("/proc/{p}/fd")) {
            for fd in fds.flatten() {
                if let Ok(target) = std::fs::read_link(fd.path())
                    && target
                        .parent()
                        .is_some_and(|d| d.parent().is_some_and(|d| d.ends_with("uid-slots")))
                    && let Some(name) = target.file_name().and_then(|n| n.to_str())
                    && name.starts_with("slot-")
                {
                    return Some(name.to_owned());
                }
            }
        }
        let status = std::fs::read_to_string(format!("/proc/{p}/status")).ok()?;
        p = status
            .lines()
            .find_map(|l| l.strip_prefix("PPid:"))?
            .trim()
            .parse()
            .ok()?;
    }
    None
}

/// Concern 290: with subordinate uids, a world-writable `build-dir` is
/// refused with upstream's `checkNotWorldWritable` error, and the build
/// fails without creating anything in it.
#[tokio::test(flavor = "multi_thread")]
async fn world_writable_build_dir_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let Some((sh, _, _)) = usable() else {
        return;
    };
    let Some((builds, _)) = build_root() else {
        return;
    };
    let ww = builds.path().join("ww");
    std::fs::create_dir(&ww).unwrap();
    std::fs::set_permissions(&ww, std::fs::Permissions::from_mode(0o777)).unwrap();
    let d = Daemon::start(
        &["--force-trusted"],
        &format!(
            "sandbox = true\nsandbox-fallback = false\nsandbox-paths = /nix/store\n\
             build-uid-broker = subuid\nbuild-userns-spawn = true\nbuild-userns-hold = 0\n\
             build-dir = {}\n",
            ww.display()
        ),
    );
    let mut c = d.connect().await;
    let drvs = Drvs {
        store_dir: d.store_dir.clone(),
        cache: MaskedHashCache::default(),
        sh,
    };
    let drv = drvs.make("ww", "echo built > $out");
    let p = drvs.add(&mut c, &drv).await;
    let (r, msgs) = tokio::time::timeout(Duration::from_secs(60), build(&mut c, &[&p]))
        .await
        .expect("the build does not hang");
    let BuildOutcome::Failure(f) = &r[0].result.outcome else {
        panic!("{r:?} {msgs}")
    };
    assert!(
        f.msg
            .contains("is world-writable or a symlink. That's not allowed for security."),
        "{f:?}"
    );
    assert_eq!(std::fs::read_dir(&ww).unwrap().count(), 0);
}
