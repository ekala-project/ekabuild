//! The async clients against the real C++ implementation: `nix-daemon
//! --stdio` for the worker client and `nix-store --serve --write` for the
//! serve client, each on a fresh store in a temporary directory (never the
//! host store or daemon).
//!
//! Skipped (with a message) when the binaries are not on `PATH`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use ekabuild_core::build_result::{BuildOutcome, BuildSuccessStatus};
use ekabuild_core::{
    DerivedPath, DrvOutput, Hash, HashAlgo, Signature, StoreDir, StorePath, UnkeyedValidPathInfo,
    ValidPathInfo,
};
use ekabuild_wire::client::{
    ClientError, ServeClient, ServeClientConfig, WorkerClient, WorkerClientConfig,
};
use ekabuild_wire::daemon::{
    BasicDerivation, ClientSettings, DerivationOutputRaw, StderrMessage, Verbosity,
};
use ekabuild_wire::serve::BuildOptions;
use ekabuild_wire::worker::{BuildMode, TrustedFlag};
use ekabuild_wire::{VersionNumber, WorkerVersion};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

fn which(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// A throwaway Nix store and configuration.
struct TempNix {
    dir: tempfile::TempDir,
}

impl TempNix {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for d in ["conf", "home", "state", "log"] {
            std::fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        std::fs::write(
            dir.path().join("conf/nix.conf"),
            "build-users-group =\nsandbox = false\nsubstituters =\n\
             experimental-features = nix-command\nrequire-sigs = false\n",
        )
        .unwrap();
        Self { dir }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn store_dir(&self) -> StoreDir {
        StoreDir::new(self.root().join("store").to_str().unwrap())
    }

    fn command(&self, program: &Path) -> Command {
        let r = self.root();
        let mut c = Command::new(program);
        c.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", r.join("home"))
            .env("XDG_CONFIG_HOME", r.join("home/.config"))
            .env("XDG_CACHE_HOME", r.join("home/.cache"))
            .env("XDG_DATA_HOME", r.join("home/.local/share"))
            .env("XDG_STATE_HOME", r.join("home/.local/state"))
            .env("NIX_STORE_DIR", r.join("store"))
            .env("NIX_STATE_DIR", r.join("state"))
            .env("NIX_LOG_DIR", r.join("log"))
            .env("NIX_CONF_DIR", r.join("conf"))
            .env("NIX_REMOTE", "local")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        c
    }

    /// Spawn `program`; with `quiet` its stderr (build logs, the error it
    /// exits with) is dropped.
    fn spawn(
        &self,
        program: &Path,
        args: &[&str],
        quiet: bool,
    ) -> (Child, ChildStdout, ChildStdin) {
        let mut cmd = self.command(program);
        if quiet {
            cmd.stderr(Stdio::null());
        }
        let mut child = cmd.args(args).spawn().unwrap();
        let out = child.stdout.take().unwrap();
        let inp = child.stdin.take().unwrap();
        (child, out, inp)
    }

    fn path(&self, n: u8, name: &str) -> StorePath {
        StorePath::from_parts(&[n; 20], name).unwrap()
    }
}

fn s(out: &mut Vec<u8>, x: &[u8]) {
    out.extend_from_slice(&(x.len() as u64).to_le_bytes());
    out.extend_from_slice(x);
    out.resize(out.len() + (8 - x.len() % 8) % 8, 0);
}

fn nar_file(contents: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for t in [
        &b"nix-archive-1"[..],
        b"(",
        b"type",
        b"regular",
        b"contents",
        contents,
        b")",
    ] {
        s(&mut v, t);
    }
    v
}

fn info_for(path: &StorePath, nar: &[u8], refs: &[&StorePath]) -> ValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, nar));
    i.nar_size = nar.len() as u64;
    i.references = refs.iter().map(|p| (*p).clone()).collect();
    ValidPathInfo {
        path: path.clone(),
        info: i,
    }
}

/// A derivation whose builder writes `$out` with `/bin/sh` builtins.
fn hello_drv(store_dir: &StoreDir, out: &StorePath) -> BasicDerivation {
    let out_s = store_dir.display(out);
    BasicDerivation {
        outputs: [(
            "out".to_owned(),
            DerivationOutputRaw {
                path: out_s.clone(),
                ..DerivationOutputRaw::default()
            },
        )]
        .into(),
        platform: "x86_64-linux".into(),
        builder: "/bin/sh".into(),
        args: vec!["-c".into(), "echo building-hello; echo hello > $out".into()],
        env: [
            ("out".to_owned(), out_s),
            ("name".to_owned(), "hello".to_owned()),
            ("system".to_owned(), "x86_64-linux".to_owned()),
            ("builder".to_owned(), "/bin/sh".to_owned()),
        ]
        .into(),
        ..BasicDerivation::default()
    }
}

fn client_version(minor: u8) -> WorkerVersion {
    if minor >= 38 {
        WorkerClientConfig::default().version
    } else {
        WorkerVersion::new(1, minor)
    }
}

#[tokio::test]
async fn worker_client_against_nix_daemon() {
    let Some(daemon) = which("nix-daemon") else {
        eprintln!("skipping: nix-daemon is not on PATH");
        return;
    };
    for minor in [18, 21, 23, 30, 32, 34, 37, 38] {
        worker_ops(&daemon, minor).await;
    }
}

async fn worker_ops(daemon: &Path, minor: u8) {
    let ctx = format!("client 1.{minor}");
    let nix = TempNix::new();
    let sd = nix.store_dir();
    let (mut child, out, inp) = nix.spawn(daemon, &["--stdio"], false);
    let cfg = WorkerClientConfig::new(sd.clone()).with_version(client_version(minor));
    let mut c = WorkerClient::handshake(out, inp, cfg).await.unwrap();
    eprintln!(
        "{ctx}: negotiated {} with {:?}",
        c.version(),
        c.daemon_nix_version()
    );
    assert_eq!(c.version().number, VersionNumber::new(1, minor), "{ctx}");
    assert_eq!(c.daemon_nix_version().is_some(), minor >= 33, "{ctx}");
    if minor >= 35 {
        assert_eq!(c.remote_trusts_us(), Some(TrustedFlag::Trusted), "{ctx}");
    }
    let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let l2 = logs.clone();
    c.set_log_sink(Box::new(move |m: StderrMessage| l2.lock().unwrap().push(m)));

    c.set_options(&ClientSettings {
        verbosity: Verbosity::Info,
        max_build_jobs: 1,
        build_cores: 1,
        use_substitutes: false,
        ..ClientSettings::default()
    })
    .await
    .unwrap();

    let (a, b, cc, d) = (
        nix.path(1, "a"),
        nix.path(2, "b"),
        nix.path(3, "c"),
        nix.path(4, "d"),
    );
    let nar_a = nar_file(&vec![b'a'; 150_000]);
    let nar_b = nar_file(b"bee");
    let nar_c = nar_file(&vec![b'c'; 70_000]);
    c.add_to_store_nar(&info_for(&a, &nar_a, &[]), nar_a.as_slice(), false, true)
        .await
        .unwrap();
    c.add_multiple_to_store(
        vec![
            (info_for(&b, &nar_b, &[&a]), nar_b.as_slice()),
            (info_for(&cc, &nar_c, &[]), nar_c.as_slice()),
        ],
        false,
        true,
    )
    .await
    .unwrap();

    let all: BTreeSet<_> = [a.clone(), b.clone(), cc.clone(), d.clone()].into();
    assert_eq!(
        c.query_valid_paths(&all, false).await.unwrap(),
        [a.clone(), b.clone(), cc.clone()].into(),
        "{ctx}"
    );
    let info = c.query_path_info(&b).await.unwrap().unwrap();
    assert_eq!(
        info.nar_hash,
        Hash::compute(HashAlgo::Sha256, &nar_b),
        "{ctx}"
    );
    assert_eq!(info.nar_size, nar_b.len() as u64, "{ctx}");
    assert_eq!(info.references, [a.clone()].into(), "{ctx}");
    assert_eq!(c.query_path_info(&d).await.unwrap(), None, "{ctx}");

    let mut got = Vec::new();
    c.nar_from_path(&a, &mut got).await.unwrap();
    assert!(got == nar_a, "{ctx}: NAR differs");

    c.add_temp_root(&a).await.unwrap();
    c.add_temp_roots(&[b.clone(), cc.clone()].into())
        .await
        .unwrap();

    let sig = Signature::parse(&format!(
        "test-1:{}",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
    ))
    .unwrap();
    c.add_signatures(&a, &[sig.clone()].into()).await.unwrap();
    let info = c.query_path_info(&a).await.unwrap().unwrap();
    assert!(info.sigs.contains(&sig), "{ctx}: {:?}", info.sigs);
    // (`AddSignatures` on an invalid path crashes some daemons, e.g.
    // Determinate Nix 3.21 / 2.34.8; use a failing `BuildPaths` instead.)
    let err = c
        .build_paths(&[DerivedPath::Opaque(d.clone())], BuildMode::Normal)
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Remote(_)), "{ctx}: {err:?}");
    assert!(
        c.is_valid_path(&a).await.unwrap(),
        "{ctx}: usable after an error"
    );

    let id = DrvOutput {
        drv_path: nix.path(5, "hello.drv"),
        output_name: "out".into(),
    };
    assert_eq!(c.query_realisation(&id).await.unwrap(), None, "{ctx}");

    if minor >= 19 {
        let m = c
            .query_missing(&[
                DerivedPath::Opaque(a.clone()),
                DerivedPath::Opaque(d.clone()),
            ])
            .await
            .unwrap();
        assert!(!m.unknown.contains(&a), "{ctx}: {m:?}");
    }

    // BuildDerivation: the .drv itself need not exist (build-remote sends
    // only the BasicDerivation).
    let out = nix.path(6, "hello");
    let drv = hello_drv(&sd, &out);
    logs.lock().unwrap().clear();
    let res = c
        .build_derivation(&nix.path(5, "hello.drv"), &drv, BuildMode::Normal)
        .await
        .unwrap();
    match &res.outcome {
        BuildOutcome::Success(s) => {
            assert_eq!(s.status, BuildSuccessStatus::Built, "{ctx}");
            if minor >= 28 {
                assert_eq!(s.built_outputs["out"].out_path, out, "{ctx}");
            }
        }
        BuildOutcome::Failure(f) => panic!("{ctx}: build failed: {}", f.msg),
    }
    assert!(c.is_valid_path(&out).await.unwrap(), "{ctx}");
    if minor >= 20 {
        let logs = logs.lock().unwrap();
        assert!(
            logs.iter()
                .any(|m| matches!(m, StderrMessage::StartActivity { .. })),
            "{ctx}: {logs:?}"
        );
    }

    if minor >= 34 {
        let rs = c
            .build_paths_with_results(&[DerivedPath::Opaque(out.clone())], BuildMode::Normal)
            .await
            .unwrap();
        assert!(
            matches!(rs[0].result.outcome, BuildOutcome::Success(_)),
            "{ctx}: {rs:?}"
        );
    } else {
        c.build_paths(&[DerivedPath::Opaque(out.clone())], BuildMode::Normal)
            .await
            .unwrap();
    }

    let mut out_nar = Vec::new();
    c.nar_from_path(&out, &mut out_nar).await.unwrap();
    assert!(
        out_nar.windows(6).any(|w| w == b"hello\n"),
        "{ctx}: output NAR"
    );

    drop(c);
    let status = child.wait().await.unwrap();
    assert!(status.success(), "{ctx}: nix-daemon exited with {status}");
}

#[tokio::test]
async fn serve_client_against_nix_store_serve() {
    let Some(nix_store) = which("nix-store") else {
        eprintln!("skipping: nix-store is not on PATH");
        return;
    };
    for minor in [5, 6, 7, 8] {
        serve_ops(&nix_store, minor).await;
    }
}

async fn serve_ops(nix_store: &Path, minor: u8) {
    let ctx = format!("serve 2.{minor}");
    let nix = TempNix::new();
    let sd = nix.store_dir();
    let (mut child, out, inp) = nix.spawn(nix_store, &["--serve", "--write"], true);
    let cfg = ServeClientConfig {
        version: VersionNumber::new(2, minor),
        ..ServeClientConfig::new(sd.clone())
    };
    let mut c = ServeClient::handshake(out, inp, cfg).await.unwrap();
    // The server may be older than the offer (2.34 speaks 2.7).
    assert!(c.version() <= VersionNumber::new(2, minor), "{ctx}");
    let minor = c.version().minor;

    let (a, b, cc, d) = (
        nix.path(1, "a"),
        nix.path(2, "b"),
        nix.path(3, "c"),
        nix.path(4, "d"),
    );
    let nar_a = nar_file(&vec![b'a'; 150_000]);
    let nar_b = nar_file(b"bee");
    let nar_c = nar_file(&vec![b'c'; 70_000]);
    c.add_to_store_nar(&info_for(&a, &nar_a, &[]), nar_a.as_slice())
        .await
        .unwrap();
    let mut info_b = info_for(&b, &nar_b, &[&a]);
    info_b.info.deriver = Some(nix.path(7, "b.drv"));
    c.import_paths(vec![
        (info_b, nar_b.as_slice()),
        (info_for(&cc, &nar_c, &[]), nar_c.as_slice()),
    ])
    .await
    .unwrap();

    let all: BTreeSet<_> = [a.clone(), b.clone(), cc.clone(), d.clone()].into();
    assert_eq!(
        c.query_valid_paths(&all, false, false).await.unwrap(),
        [a.clone(), b.clone(), cc.clone()].into(),
        "{ctx}"
    );
    let infos = c
        .query_path_infos(&[a.clone(), b.clone(), d.clone()].into())
        .await
        .unwrap();
    assert_eq!(
        infos.keys().cloned().collect::<BTreeSet<_>>(),
        [a.clone(), b.clone()].into(),
        "{ctx}"
    );
    let ib = &infos[&b];
    assert_eq!(ib.references, [a.clone()].into(), "{ctx}");
    assert_eq!(ib.nar_size, nar_b.len() as u64, "{ctx}");
    assert_eq!(
        ib.nar_hash,
        Hash::compute(HashAlgo::Sha256, &nar_b),
        "{ctx}"
    );
    assert_eq!(ib.deriver, Some(nix.path(7, "b.drv")), "{ctx}");

    let mut got = Vec::new();
    c.nar_from_path(&a, &mut got).await.unwrap();
    assert!(got == nar_a, "{ctx}: NAR differs");

    let out = nix.path(6, "hello");
    let opts = BuildOptions {
        max_silent_time: 0,
        build_timeout: 0,
        max_log_size: 0,
        nr_repeats: 0,
        enforce_determinism: false,
        keep_failed: false,
    };
    let res = c
        .build_derivation(&nix.path(5, "hello.drv"), &hello_drv(&sd, &out), &opts)
        .await
        .unwrap();
    match &res.outcome {
        BuildOutcome::Success(s) => {
            assert_eq!(s.status, BuildSuccessStatus::Built, "{ctx}");
            if minor >= 6 {
                assert_eq!(s.built_outputs["out"].out_path, out, "{ctx}");
            }
        }
        BuildOutcome::Failure(f) => panic!("{ctx}: build failed: {}", f.msg),
    }
    assert!(
        c.query_valid_paths(&[out.clone()].into(), false, false)
            .await
            .unwrap()
            .contains(&out),
        "{ctx}"
    );

    // An invalid path makes the server exit: the client is broken after.
    let err = c.nar_from_path(&d, &mut Vec::new()).await.unwrap_err();
    assert!(!err.is_recoverable(), "{ctx}: {err:?}");
    assert!(c.is_broken());
    drop(c);
    let _ = child.wait().await;
}
