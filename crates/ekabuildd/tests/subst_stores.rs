//! Substitution from other stores (concern 248): a second ekabuildd on a
//! relocated store with the same store dir serves paths over `unix://`
//! and `ssh-ng://localhost` (fake ssh running `ekabuildd --stdio`), and
//! then, stopped, as a local store at another root. The trust check is a
//! binary cache's: unsigned paths need `?trusted=1`, signed ones a key in
//! `trusted-public-keys`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::{Path, PathBuf};

use common::*;
use ekabuild_core::{StoreDir, StorePath, ValidPathInfo, nix32};
use ekabuild_subst::signing::{SecretKey, sign};
use ekabuild_wire::daemon::{Request, StderrMessage};

fn key() -> SecretKey {
    SecretKey::from_seed("test-store-1", &[9; 32])
}

fn public_key() -> String {
    key().to_public_key().unwrap().to_string_repr()
}

fn path(name: &str, n: u8) -> StorePath {
    StorePath::from_base_name(&format!("{}-{name}", nix32::encode(&[n; 20]))).unwrap()
}

/// The store dir both daemons use, and the source daemon's root.
struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("store")).unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        Self { dir }
    }

    fn base(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap()
    }

    fn store_dir(&self) -> StoreDir {
        StoreDir::new(self.base().join("store").to_str().unwrap())
    }

    /// The source store's URI: rooted at `src`, store dir ours.
    fn src_store(&self) -> String {
        format!(
            "{}?store={}",
            self.base().join("src").display(),
            self.store_dir().as_str()
        )
    }

    /// The source daemon, serving the relocated store.
    fn source(&self) -> Daemon {
        let mut d = Daemon::start(&["--force-trusted", "--store", &self.src_store()], "");
        d.store_dir = self.store_dir();
        d
    }

    /// The substituting daemon, with its store at our store dir.
    fn target(&self) -> Daemon {
        let sd = self.base().join("store");
        let mut d = Daemon::start_env(
            &["--force-trusted"],
            "",
            &[("NIX_STORE_DIR", sd.as_os_str())],
        );
        d.store_dir = self.store_dir();
        d
    }
}

/// Adds `dep` and `top` (referring to `dep`) to `src`, signed or not.
async fn populate(src: &Daemon, signed: bool) -> (StorePath, StorePath) {
    let sd = &src.store_dir;
    let (dep, top) = (path("dep", 1), path("top", 2));
    let nar_dep = file_nar(b"dependency\n", false);
    let nar_top = dir_nar();
    let mut i_dep = info_for(dep.clone(), &nar_dep);
    let mut i_top: ValidPathInfo = info_for(top.clone(), &nar_top);
    i_top.info.references = [dep.clone()].into();
    if signed {
        sign(sd, &mut i_dep, &key()).unwrap();
        sign(sd, &mut i_top, &key()).unwrap();
    }
    let mut c = src.connect().await;
    c.call_framed(&nar_req(i_dep), &nar_dep).await.unwrap();
    c.call_framed(&nar_req(i_top), &nar_top).await.unwrap();
    assert!(c.is_valid(&top).await);
    (dep, top)
}

/// `EnsurePath(top)` on `target` with these substituter settings.
async fn ensure(
    target: &Daemon,
    substituters: &str,
    keys: &str,
    top: &StorePath,
) -> (String, Result<(), String>) {
    let mut c = target.connect().await;
    c.call(&set_options(&[
        ("substituters", substituters),
        ("trusted-public-keys", keys),
    ]))
    .await
    .unwrap();
    let req = Request::EnsurePath(top.clone());
    c.send(&req).await;
    let (msgs, err) = c.messages().await;
    // Messages and activity texts, one per line.
    let log: String = msgs
        .into_iter()
        .filter_map(|m| match m {
            StderrMessage::Next(s) => Some(s),
            StderrMessage::StartActivity { text, .. } => Some(format!("{text}\n")),
            _ => None,
        })
        .collect();
    match err {
        Some(e) => (log, Err(e.msg)),
        // The response (`1`) is left unread: the connection is dropped.
        None => (log, Ok(())),
    }
}

fn ekabuildd() -> &'static str {
    env!("CARGO_BIN_EXE_ekabuildd")
}

fn unix_uri(socket: &Path) -> String {
    format!("unix://{}", socket.display())
}

#[tokio::test(flavor = "multi_thread")]
async fn substitutes_from_a_daemon_socket() {
    let env = Env::new();
    let src = env.source();
    let (dep, top) = populate(&src, false).await;
    let uri = unix_uri(&src.socket);

    // Unsigned, under `require-sigs`: refused, with upstream's warning.
    let t = env.target();
    let (log, r) = ensure(&t, &uri, &public_key(), &top).await;
    // (Upstream's warning goes to the daemon's log.)
    assert!(r.is_err(), "{log}");
    let mut c = t.connect().await;
    assert!(!c.is_valid(&top).await);
    assert!(!c.is_valid(&dep).await);

    // `?trusted=1`: accepted, references first.
    let (log, r) = ensure(&t, &format!("{uri}?trusted=1"), "", &top).await;
    r.unwrap_or_else(|e| panic!("{e}: {log}"));
    assert!(
        log.contains(&format!(
            "copying path '{}' from '{uri}'",
            t.store_dir.display(&top)
        )),
        "{log}"
    );
    let mut c = t.connect().await;
    assert!(c.is_valid(&dep).await);
    assert!(c.is_valid(&top).await);
    // The same bytes.
    let mut s = src.connect().await;
    assert_eq!(c.nar_from_path(&top).await, s.nar_from_path(&top).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_paths_need_a_trusted_key() {
    let env = Env::new();
    let src = env.source();
    let (dep, top) = populate(&src, true).await;
    let uri = unix_uri(&src.socket);
    let t = env.target();
    let other = SecretKey::from_seed("other-1", &[3; 32])
        .to_public_key()
        .unwrap()
        .to_string_repr();
    let (log, r) = ensure(&t, &uri, &other, &top).await;
    assert!(r.is_err(), "{log}");
    let (log, r) = ensure(&t, &uri, &public_key(), &top).await;
    r.unwrap_or_else(|e| panic!("{e}: {log}"));
    let mut c = t.connect().await;
    assert!(c.is_valid(&dep).await);
    assert!(c.is_valid(&top).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn substitutes_over_ssh_ng_localhost() {
    let env = Env::new();
    let src = env.source();
    let (dep, top) = populate(&src, true).await;
    let t = env.target();
    // Fake ssh (`localhost`) runs `ekabuildd --stdio --store unix://…`.
    let uri = format!(
        "ssh-ng://localhost?remote-program={}&remote-store={}",
        ekabuildd(),
        unix_uri(&src.socket)
    );
    let (log, r) = ensure(&t, &uri, &public_key(), &top).await;
    r.unwrap_or_else(|e| panic!("{e}: {log}"));
    assert!(
        log.contains(&format!(
            "copying path '{}' from 'ssh-ng://localhost'",
            t.store_dir.display(&top)
        )),
        "{log}"
    );
    let mut c = t.connect().await;
    assert!(c.is_valid(&dep).await);
    assert!(c.is_valid(&top).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn substitutes_from_a_local_store_at_another_root() {
    let env = Env::new();
    let (dep, top) = {
        let src = env.source();
        populate(&src, false).await
    };
    let t = env.target();
    let uri = format!("{}&trusted=1", env.src_store());
    let (log, r) = ensure(&t, &uri, "", &top).await;
    r.unwrap_or_else(|e| panic!("{e}: {log}"));
    let mut c = t.connect().await;
    assert!(c.is_valid(&dep).await);
    assert!(c.is_valid(&top).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn unreachable_store_is_a_failed_substituter() {
    let env = Env::new();
    let t = env.target();
    let top = path("top", 2);
    let uri = format!(
        "unix://{}?trusted=1",
        env.base().join("no-such-socket").display()
    );
    let (log, r) = ensure(&t, &uri, "", &top).await;
    let e = r.unwrap_err();
    assert!(
        log.contains("cannot open connection to remote store") || e.contains("cannot open"),
        "{e}: {log}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn own_socket_as_substituter_does_not_hang() {
    let env = Env::new();
    let t = env.target();
    let top = path("top", 2);
    let uri = format!("{}?trusted=1", unix_uri(&t.socket));
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        ensure(&t, &uri, "", &top),
    )
    .await
    .expect("substituting from the daemon itself hangs");
    assert!(r.1.is_err(), "{}", r.0);
}

/// `name` on the test's `PATH`.
fn which(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// A C++ Nix store at another root, read as a local store, over `ssh://localhost` (`nix-store --serve`) and over `ssh-ng://localhost`
/// (`nix-daemon --stdio`). Skipped without C++ Nix on `PATH`.
#[tokio::test(flavor = "multi_thread")]
async fn substitutes_from_cpp_nix_stores() {
    let (Some(nix_store), Some(nix_daemon)) = (which("nix-store"), which("nix-daemon")) else {
        eprintln!("skipping: nix-store or nix-daemon is not on PATH");
        return;
    };
    let env = Env::new();
    let file = env.base().join("hello.txt");
    std::fs::write(&file, "hello from C++ Nix\n").unwrap();
    let out = std::process::Command::new(&nix_store)
        .args(["--store", &env.src_store(), "--add"])
        .arg(&file)
        .env_remove("NIX_REMOTE")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let shown = String::from_utf8(out.stdout).unwrap();
    let p = env.store_dir().parse_path(shown.trim()).unwrap();
    // `remote-store` as a query value.
    let remote = env
        .src_store()
        .replace('%', "%25")
        .replace('?', "%3F")
        .replace('=', "%3D")
        .replace('&', "%26");
    for uri in [
        format!(
            "ssh://localhost?remote-program={}&remote-store={remote}&trusted=1",
            nix_store.display()
        ),
        format!(
            "ssh-ng://localhost?remote-program={}&remote-store={remote}&trusted=1",
            nix_daemon.display()
        ),
        // A local store at another root: its C++ database, read in-process.
        format!("{}&trusted=1", env.src_store()),
    ] {
        let t = env.target();
        let (log, r) = ensure(&t, &uri, "", &p).await;
        r.unwrap_or_else(|e| panic!("{uri}: {e}: {log}"));
        let mut c = t.connect().await;
        assert!(c.is_valid(&p).await, "{uri}");
        drop(t);
        // The next target starts on an empty store dir.
        let sd = env.base().join("store");
        let _ = std::process::Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&sd)
            .status();
        std::fs::remove_dir_all(&sd).unwrap();
        std::fs::create_dir_all(&sd).unwrap();
    }
}

/// `substituters = local` in a daemon serving a relocated store (as a
/// `--substitute-on-destination` remote does, upstream's
/// `nix-copy-ssh-common.sh`): `local` is the default store of the
/// environment, here a C++ Nix store without a daemon, read in-process.
#[tokio::test(flavor = "multi_thread")]
async fn local_is_the_environments_default_store() {
    let Some(nix_store) = which("nix-store") else {
        eprintln!("skipping: nix-store is not on PATH");
        return;
    };
    let env = Env::new();
    let state = env.base().join("cpp-state");
    let file = env.base().join("hello.txt");
    std::fs::write(&file, "hello from the default store\n").unwrap();
    let out = std::process::Command::new(&nix_store)
        .args([
            "--store",
            &format!("local?state={}", state.display()),
            "--add",
        ])
        .arg(&file)
        .env_remove("NIX_REMOTE")
        .env("NIX_STORE_DIR", env.base().join("store"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let p = env
        .store_dir()
        .parse_path(String::from_utf8(out.stdout).unwrap().trim())
        .unwrap();
    // The target serves `<base>/tgt` with our store dir; the environment's
    // default store is the C++ one.
    let tgt = format!(
        "{}?store={}",
        env.base().join("tgt").display(),
        env.store_dir().as_str()
    );
    let sd = env.base().join("store");
    let mut t = Daemon::start_env(
        &["--force-trusted", "--store", &tgt],
        "",
        &[
            ("NIX_STORE_DIR", sd.as_os_str()),
            ("NIX_STATE_DIR", state.as_os_str()),
        ],
    );
    t.store_dir = env.store_dir();
    let (log, r) = ensure(&t, "local?trusted=1", "", &p).await;
    r.unwrap_or_else(|e| panic!("{e}: {log}"));
    assert!(t.connect().await.is_valid(&p).await);
}
