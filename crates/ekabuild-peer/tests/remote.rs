//! Remote executors against real remotes on temporary chroot stores
//! (`docs/m5-design.md` §2.3, §2.5, §4, §6): the C++ `nix-daemon --stdio`
//! (`ssh-ng://localhost`, fake ssh as upstream) and `nix-store --serve
//! --write` (`ssh://localhost`), and `ekabuildd --stdio` (a local-store
//! machine). Home is another chroot store, reached through a worker
//! connection; every store has the logical store dir `/nix/store`, so
//! paths mean the same everywhere. Never touches the host store.
//!
//! Skipped (with a message) when `nix-daemon`/`nix-store`/`nix-instantiate`
//! or the `ekabuildd` binary are missing.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use ekabuild_config::machines::{BuilderPolicy, parse_config};
use ekabuild_core::derivation::{
    BasicDerivation, DerivationOptions, ExperimentalFeatures, aterm, name_from_path,
};
use ekabuild_core::{StoreDir, StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_peer::remote::{
    EndpointOptions, MachineConfig, NarStream, PathSource, Relays, RemoteMachine, RemoteSettings,
    executor,
};
use ekabuild_sched::executor::{
    BuildEvent, EventSink, Executor, ExecutorId, FetchError, ImportSink, LostAt, RunOutcome,
    TrustClass,
};
use ekabuild_sched::place::{StagePath, StageSource, StagingPlan};
use ekabuild_sched::{BuildJob, BuildMode, PathLocks, Priority};
use ekabuild_wire::client::{WorkerClient, WorkerClientConfig};
use futures::future::BoxFuture;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio_util::io::StreamReader;

fn which(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

fn have_nix() -> bool {
    let ok = ["nix-daemon", "nix-store", "nix-instantiate"]
        .iter()
        .all(|p| which(p).is_some());
    if !ok {
        eprintln!("skipping: nix-daemon, nix-store or nix-instantiate is not on PATH");
    }
    ok
}

/// The `ekabuildd` built alongside the tests (`cargo test --workspace`).
fn ekabuildd() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let p = exe.parent()?.parent()?.join("ekabuildd");
    if p.is_file() {
        Some(p)
    } else {
        eprintln!("skipping: {} is not built", p.display());
        None
    }
}

/// Temporary configuration and stores.
struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for d in ["conf", "home-dir", "ekabuild-conf"] {
            std::fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        std::fs::write(
            dir.path().join("conf/nix.conf"),
            "build-users-group =\nsubstituters =\nrequire-sigs = false\n\
             experimental-features = nix-command\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("ekabuild-conf/nix.conf"),
            "build-users-group =\nsubstituters =\nrequire-sigs = false\n",
        )
        .unwrap();
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn env(&self) -> Vec<(OsString, OsString)> {
        let d = self.dir.path();
        vec![
            ("NIX_CONF_DIR".into(), d.join("conf").into()),
            ("NIX_USER_CONF_FILES".into(), "".into()),
            ("HOME".into(), d.join("home-dir").into()),
            ("XDG_CACHE_HOME".into(), d.join("home-dir/.cache").into()),
            ("NIX_DAEMON_SOCKET_PATH".into(), d.join("no-socket").into()),
        ]
    }

    fn command(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.envs(self.env()).kill_on_drop(true);
        c
    }

    /// `nix-instantiate --store <root> -E <expr>`.
    async fn instantiate(&self, root: &Path, expr: &str) -> StorePath {
        let out = self
            .command("nix-instantiate")
            .arg("--store")
            .arg(root)
            .args(["-E", expr])
            .stderr(Stdio::null())
            .output()
            .await
            .unwrap();
        assert!(out.status.success(), "nix-instantiate failed");
        let s = String::from_utf8(out.stdout).unwrap();
        StoreDir::default().parse_path(s.trim()).unwrap()
    }

    /// A store path an expression evaluates to (`builtins.toFile`),
    /// written to `root`'s store.
    async fn eval_path(&self, root: &Path, expr: &str) -> StorePath {
        let out = self
            .command("nix-instantiate")
            .arg("--store")
            .arg(root)
            .args(["--eval", "--read-write-mode", "-E", expr])
            .stderr(Stdio::null())
            .output()
            .await
            .unwrap();
        assert!(out.status.success(), "nix-instantiate --eval failed");
        let s = String::from_utf8(out.stdout).unwrap();
        StoreDir::default()
            .parse_path(s.trim().trim_matches('"'))
            .unwrap()
    }

    /// `nix-store --store <root> --gc`.
    async fn gc(&self, root: &Path) {
        let st = self
            .command("nix-store")
            .arg("--store")
            .arg(root)
            .arg("--gc")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .unwrap();
        assert!(st.success());
    }

    fn options(&self) -> EndpointOptions {
        let mut o = EndpointOptions {
            env: self.env(),
            ..EndpointOptions::default()
        };
        o.ssh.state_dir = self.path("ssh");
        o
    }

    fn machine(
        &self,
        line: &str,
        opts: &EndpointOptions,
        home: Arc<dyn PathSource>,
        relays: Relays,
    ) -> (Arc<dyn Executor>, RemoteMachine) {
        self.machine_with(line, opts, home, relays, RemoteSettings::default())
    }

    /// [`Env::machine`] with `settings` (its connect timeout replaced).
    fn machine_with(
        &self,
        line: &str,
        opts: &EndpointOptions,
        home: Arc<dyn PathSource>,
        relays: Relays,
        settings: RemoteSettings,
    ) -> (Arc<dyn Executor>, RemoteMachine) {
        let systems = BTreeSet::from(["x86_64-linux".to_owned()]);
        let m = parse_config(&systems, line).unwrap().remove(0);
        let cfg = MachineConfig::from_machine(
            &m,
            &BuilderPolicy::default(),
            opts,
            StoreDir::default(),
            RemoteSettings {
                connect_timeout: Duration::from_secs(20),
                ..settings
            },
        )
        .unwrap();
        executor(cfg, home, relays)
    }

    /// Home's store as a source (a worker connection to it).
    fn home_source(&self, home: &Path) -> Arc<dyn PathSource> {
        let (_, m) = self.machine(
            &format!("ssh-ng://localhost?remote-store={}", home.display()),
            &self.options(),
            Arc::new(NoSource),
            Relays::default(),
        );
        m.source()
    }
}

/// A source with nothing in it.
struct NoSource;

impl PathSource for NoSource {
    fn name(&self) -> String {
        "nowhere".into()
    }

    fn path_infos(
        &self,
        _: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<BTreeMap<StorePath, UnkeyedValidPathInfo>, String>> {
        Box::pin(async { Ok(BTreeMap::new()) })
    }

    fn nar(&self, _: StorePath) -> BoxFuture<'static, Result<NarStream, String>> {
        Box::pin(async { Err("nothing here".into()) })
    }
}

/// Imports into home's store over `AddToStoreNar` (the test's stand-in
/// for ekabuildd's import path).
struct HomeSink {
    client: tokio::sync::Mutex<WorkerClient<ChildStdout, ChildStdin>>,
    _child: Child,
    imported: parking_lot::Mutex<Vec<(ExecutorId, TrustClass, StorePath)>>,
}

impl HomeSink {
    async fn new(env: &Env, home: &Path) -> Arc<Self> {
        let mut child = env
            .command("nix-daemon")
            .arg("--stdio")
            .arg("--store")
            .arg(home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (out, inp) = (child.stdout.take().unwrap(), child.stdin.take().unwrap());
        let client = WorkerClient::handshake(out, inp, WorkerClientConfig::default())
            .await
            .unwrap();
        Arc::new(Self {
            client: tokio::sync::Mutex::new(client),
            _child: child,
            imported: parking_lot::Mutex::default(),
        })
    }

    async fn valid(&self, p: &StorePath) -> bool {
        self.client.lock().await.is_valid_path(p).await.unwrap()
    }
}

struct SinkRef(Arc<HomeSink>);

impl ImportSink for SinkRef {
    fn import(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        path: &StorePath,
        info: &UnkeyedValidPathInfo,
        nar: NarStream,
    ) -> BoxFuture<'static, Result<(), FetchError>> {
        let me = Arc::clone(&self.0);
        let vpi = ValidPathInfo {
            path: path.clone(),
            info: info.clone(),
        };
        let from = from.clone();
        Box::pin(async move {
            let reader = StreamReader::new(nar);
            me.client
                .lock()
                .await
                .add_to_store_nar(&vpi, reader, false, true)
                .await
                .map_err(|e| FetchError::Rejected(e.to_string()))?;
            me.imported.lock().push((from, class, vpi.path));
            Ok(())
        })
    }
}

/// A job for `drv_path`, read from `root`'s store, with `inputs` as its
/// staging plan (all from home).
fn job(root: &Path, drv_path: &StorePath, inputs: &[StorePath]) -> BuildJob {
    let sd = StoreDir::default();
    let text = std::fs::read(root.join("nix/store").join(drv_path.to_string())).unwrap();
    let name = name_from_path(drv_path).unwrap();
    let d = aterm::parse(&sd, &text, name, ExperimentalFeatures::ALL, false).unwrap();
    let outputs = d
        .outputs_and_opt_paths(&sd)
        .unwrap()
        .into_iter()
        .map(|(n, (_, p))| (n, p))
        .collect();
    let drv = BasicDerivation {
        name: d.name,
        outputs: d.outputs,
        inputs: d.inputs.srcs,
        platform: d.platform,
        builder: d.builder,
        args: d.args,
        env: d.env,
        structured_attrs: d.structured_attrs,
    };
    BuildJob {
        drv_path: drv_path.clone(),
        drv: Arc::new(drv),
        options: Arc::new(DerivationOptions::default()),
        mode: BuildMode::Normal,
        outputs,
        context: None,
        path_locks: PathLocks::standalone(),
        staging: Some(plan(inputs)),
        speculative: None,
        reservation: None,
        peak_mem: None,
    }
}

fn plan(inputs: &[StorePath]) -> StagingPlan {
    StagingPlan {
        closure: inputs.to_vec(),
        missing: inputs
            .iter()
            .map(|p| StagePath {
                path: p.clone(),
                source: StageSource::Home,
                nar_size: 0,
            })
            .collect(),
    }
}

async fn run(exec: &Arc<dyn Executor>, job: BuildJob) -> (RunOutcome, Vec<BuildEvent>) {
    let pool = exec.pool();
    let grant = pool.acquire(pool.ticket(), Priority::Interactive, 1).await;
    let (sink, mut rx) = EventSink::channel();
    let out = exec.run(job, grant, sink).await;
    let mut evs = Vec::new();
    while let Ok(e) = rx.try_recv() {
        evs.push(e);
    }
    (out, evs)
}

fn log_text(evs: &[BuildEvent]) -> String {
    let mut s = String::new();
    for e in evs {
        if let BuildEvent::Log(b) = e {
            s.push_str(&String::from_utf8_lossy(b));
        }
    }
    s
}

/// The inputs of the test derivations: `b` references `a`.
const INPUTS: &str = r#"a = builtins.toFile "a" "input-a"; b = builtins.toFile "b" "ref ${a}";"#;

fn drv_expr(name: &str, script: &str) -> String {
    format!(
        r#"let {INPUTS} in derivation {{ name = "{name}"; system = "x86_64-linux"; builder = "/bin/sh"; args = ["-c" "{script}"]; dep = b; }}"#
    )
}

/// The input paths `a` and `b` (referenced by every test derivation).
async fn inputs(env: &Env, home: &Path) -> (StorePath, StorePath) {
    let a = env.eval_path(home, &format!(r#"let {INPUTS} in a"#)).await;
    let b = env.eval_path(home, &format!(r#"let {INPUTS} in b"#)).await;
    (a, b)
}

/// Build on the machine of `line` (without `builds`, the build may also
/// fail remotely: its failure must be passed through), stage again, copy
/// back.
async fn build_and_fetch(
    env: &Env,
    line: &str,
    opts: &EndpointOptions,
    remote_root: &Path,
    builds: bool,
) {
    let home = env.path("home");
    let (a, b) = inputs(env, &home).await;
    let drv = env
        .instantiate(&home, &drv_expr("t1", "echo building-t1; echo ok > $out"))
        .await;
    let source = env.home_source(&home);
    let (exec, m) = env.machine(line, opts, source, Relays::default());
    assert!(exec.remote().is_some());
    let r = exec.remote().unwrap();

    // Build: inputs are staged, the output stays remote (lazy copy-back).
    let j = job(&home, &drv, &[b.clone(), a.clone()]);
    let out_path = j.outputs["out"].clone().unwrap();
    let (out, evs) = run(&exec, j.clone()).await;
    assert_eq!(m.counters().staged_paths, 2, "{line}");
    if builds {
        let outs = match out {
            RunOutcome::BuiltRemote(o, _) => o,
            o => panic!("{line}: {o:?}"),
        };
        assert_eq!(outs["out"].path, out_path);
        assert!(outs["out"].info.nar_size > 0);
        assert!(
            evs.iter()
                .any(|e| matches!(e, BuildEvent::Started { machine } if *machine == m.uri())),
            "{line}: {evs:?}"
        );
        assert!(log_text(&evs).contains("building-t1"), "{line}: {evs:?}");
        assert_eq!(
            r.probe(vec![a.clone(), out_path.clone()]).await.unwrap(),
            BTreeSet::from([a.clone(), out_path.clone()])
        );
    } else {
        match out {
            RunOutcome::Failed(ekabuild_sched::RunFailure::Other(f), _) => assert!(
                f.msg.starts_with(&format!(
                    "build of '/nix/store/{drv}' on '{}' failed: ",
                    m.uri()
                )),
                "{}",
                f.msg
            ),
            RunOutcome::BuiltRemote(..) => {}
            o => panic!("{line}: {o:?}"),
        }
    }

    // Staging again moves nothing.
    r.stage(plan(&[b.clone(), a.clone()]), EventSink::channel().0)
        .await
        .unwrap();
    assert_eq!(m.counters().staged_paths, 2, "{line}");

    // Copy-back through the sink, into another store.
    let back = env.path(&format!(
        "back-{}",
        remote_root.file_name().unwrap().to_string_lossy()
    ));
    let sink = HomeSink::new(env, &back).await;
    let want = if builds {
        vec![out_path.clone()]
    } else {
        // References first is the executor's job.
        vec![b.clone(), a.clone()]
    };
    for p in &want {
        assert!(!sink.valid(p).await);
    }
    r.fetch(want.clone(), Arc::new(SinkRef(Arc::clone(&sink))))
        .await
        .unwrap();
    for p in &want {
        assert!(sink.valid(p).await, "{line}");
    }
    assert_eq!(m.counters().fetched_paths, want.len() as u64);
    let imported: Vec<StorePath> = sink
        .imported
        .lock()
        .iter()
        .map(|(e, c, p)| {
            assert_eq!((e, *c), (&exec.id(), TrustClass::Trusted));
            p.clone()
        })
        .collect();
    if builds {
        assert_eq!(imported, std::slice::from_ref(&out_path));
        let real =
            std::fs::read_to_string(remote_root.join("nix/store").join(out_path.to_string()));
        assert_eq!(real.unwrap(), "ok\n");
    } else {
        assert_eq!(imported, [a.clone(), b.clone()]);
    }

    // A failing build: the remote's status with upstream's prefix.
    let bad = env
        .instantiate(&home, &drv_expr("bad", "echo failing; exit 3"))
        .await;
    let (out, _) = run(&exec, job(&home, &bad, &[b.clone(), a.clone()])).await;
    match out {
        RunOutcome::Failed(ekabuild_sched::RunFailure::Other(f), _) => {
            assert!(
                f.msg.starts_with(&format!(
                    "build of '/nix/store/{bad}' on '{}' failed: ",
                    m.uri()
                )),
                "{}",
                f.msg
            );
        }
        o => panic!("{line}: {o:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn worker_executor_against_nix_daemon() {
    if !have_nix() {
        return;
    }
    let env = Env::new();
    let r1 = env.path("r1");
    let line = format!(
        "ssh-ng://localhost?remote-store={} x86_64-linux - 2",
        r1.display()
    );
    tokio::time::timeout(
        Duration::from_secs(300),
        build_and_fetch(&env, &line, &env.options(), &r1, true),
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_executor_against_nix_store_serve() {
    if !have_nix() {
        return;
    }
    let env = Env::new();
    let r2 = env.path("r2");
    let line = format!("ssh://localhost?remote-store={}", r2.display());
    tokio::time::timeout(
        Duration::from_secs(300),
        build_and_fetch(&env, &line, &env.options(), &r2, true),
    )
    .await
    .unwrap();
}

/// Whether ekabuildd's default `sandbox-paths` has a `/bin/sh` (upstream's
/// `SANDBOX_SHELL`): `EKABUILD_SANDBOX_SHELL` at build or run time (the
/// child inherits this process's environment). Without one, a relocated
/// store's sandbox has no `/bin/sh`, exactly as for a C++ Nix built
/// without `SANDBOX_SHELL` (concern 147).
fn sandbox_shell_known() -> bool {
    std::env::var_os("EKABUILD_SANDBOX_SHELL").is_some_and(|v| !v.is_empty())
        || option_env!("EKABUILD_SANDBOX_SHELL").is_some_and(|v| !v.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn worker_executor_against_ekabuildd() {
    if !have_nix() {
        return;
    }
    let Some(daemon) = ekabuildd() else {
        return;
    };
    let env = Env::new();
    let r3 = env.path("r3");
    let mut opts = env.options();
    opts.ekabuildd = daemon;
    // ekabuildd reads its own configuration (it builds in a relocated
    // store, so always in the namespace sandbox).
    opts.env
        .push(("NIX_CONF_DIR".into(), env.path("ekabuild-conf").into()));
    // As the daemon sets them (WP6): the remote does not offload again.
    opts.remote_options = vec![
        ("builders".into(), String::new()),
        ("substitute".into(), "false".into()),
    ];
    let line = format!("{} x86_64-linux - 2", r3.display());
    tokio::time::timeout(
        Duration::from_secs(300),
        build_and_fetch(&env, &line, &opts, &r3, sandbox_shell_known()),
    )
    .await
    .unwrap();
}

/// Concurrent `--stdio` sessions on one relocated store share one server
/// (concern 87): parallel probes on several connections all succeed at
/// once instead of waiting for each other.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_ekabuildd_sessions() {
    if !have_nix() {
        return;
    }
    let Some(daemon) = ekabuildd() else {
        return;
    };
    let env = Env::new();
    let home = env.path("home");
    let (a, _) = inputs(&env, &home).await;
    let r4 = env.path("r4");
    let mut opts = env.options();
    opts.ekabuildd = daemon;
    opts.env
        .push(("NIX_CONF_DIR".into(), env.path("ekabuild-conf").into()));
    let line = format!("{} x86_64-linux - 4", r4.display());
    let (exec, m) = env.machine(&line, &opts, env.home_source(&home), Relays::default());
    let r = exec.remote().unwrap();
    // Staging (a transfer connection) and probing (the control
    // connection) at once: two live sessions on one store.
    let started = std::time::Instant::now();
    let probes = futures::future::join_all((0..4).map(|_| r.probe(vec![a.clone()]))).await;
    for p in probes {
        assert!(p.unwrap().is_empty());
    }
    let (x, y) = tokio::join!(
        r.stage(plan(std::slice::from_ref(&a)), EventSink::channel().0),
        r.probe(vec![a.clone()]),
    );
    x.unwrap();
    y.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(r.probe(vec![a.clone()]).await.unwrap(), BTreeSet::from([a]));
    assert!(m.counters().connections >= 2, "{:?}", m.counters());
}

/// `QueryMissing` on an ekabuildd machine (`remote-query-missing-threshold`,
/// `docs/m5-design.md` §3.1): over the worker protocol the remote answers
/// (it substitutes nothing here: `substitute = false`); a staged path is
/// not missing.
#[tokio::test(flavor = "multi_thread")]
async fn query_missing_on_an_ekabuildd_machine() {
    if !have_nix() {
        return;
    }
    let Some(daemon) = ekabuildd() else {
        return;
    };
    let env = Env::new();
    let home = env.path("home");
    let (a, b) = inputs(&env, &home).await;
    let r5 = env.path("r5");
    let mut opts = env.options();
    opts.ekabuildd = daemon;
    opts.env
        .push(("NIX_CONF_DIR".into(), env.path("ekabuild-conf").into()));
    opts.remote_options = vec![
        ("builders".into(), String::new()),
        ("substitute".into(), "false".into()),
    ];
    let line = format!("{} x86_64-linux - 1", r5.display());
    let (exec, m) = env.machine(&line, &opts, env.home_source(&home), Relays::default());
    let r = exec.remote().unwrap();
    let q = m.query_missing(vec![a.clone(), b.clone()]).await.unwrap();
    let q = q.expect("a worker-protocol remote answers QueryMissing");
    assert!(q.will_substitute.is_empty(), "{q:?}");
    assert_eq!(q.download_size, 0);
    r.stage(plan(std::slice::from_ref(&a)), EventSink::channel().0)
        .await
        .unwrap();
    let q = r.query_missing(vec![a.clone()]).await.unwrap().unwrap();
    assert!(q.will_substitute.is_empty());
}

/// `remote-upload-bandwidth` (`docs/m5-design.md` §3.4): staging 1 MiB
/// through a 256 KiB/s bucket takes about 3 s (the first 256 KiB are the
/// burst).
#[tokio::test(flavor = "multi_thread")]
async fn upload_bandwidth_paces_staging() {
    if !have_nix() {
        return;
    }
    let Some(daemon) = ekabuildd() else {
        return;
    };
    let env = Env::new();
    let home = env.path("home");
    let big = env
        .eval_path(
            &home,
            r#"builtins.toFile "big" (builtins.concatStringsSep "" (builtins.genList (_: "0123456789abcdef") 65536))"#,
        )
        .await;
    let r6 = env.path("r6");
    let mut opts = env.options();
    opts.ekabuildd = daemon;
    opts.env
        .push(("NIX_CONF_DIR".into(), env.path("ekabuild-conf").into()));
    let line = format!("{} x86_64-linux - 1", r6.display());
    let settings = RemoteSettings {
        upload_bucket: ekabuild_peer::bandwidth::SharedBucket::new(256 << 10),
        ..RemoteSettings::default()
    };
    let (exec, _m) = env.machine_with(
        &line,
        &opts,
        env.home_source(&home),
        Relays::default(),
        settings,
    );
    let r = exec.remote().unwrap();
    let t0 = std::time::Instant::now();
    r.stage(plan(std::slice::from_ref(&big)), EventSink::channel().0)
        .await
        .unwrap();
    let took = t0.elapsed();
    assert!(took >= Duration::from_millis(2500), "{took:?}");
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert_eq!(
        r.probe(vec![big.clone()]).await.unwrap(),
        BTreeSet::from([big])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_stagings_share_uploads() {
    if !have_nix() {
        return;
    }
    let env = Env::new();
    let home = env.path("home");
    // A 16 MiB input, so the first upload is still running when the
    // second staging looks.
    let big = env
        .eval_path(
            &home,
            r#"builtins.toFile "big" (builtins.concatStringsSep "" (builtins.genList (x: "0123456789abcdef") 1048576))"#,
        )
        .await;
    let r1 = env.path("r1");
    let (exec, m) = env.machine(
        &format!(
            "ssh-ng://localhost?remote-store={} x86_64-linux - 1",
            r1.display()
        ),
        &env.options(),
        env.home_source(&home),
        Relays::default(),
    );
    let r = exec.remote().unwrap();
    // Create the remote store first (C++ Nix initialises a new database
    // under an exclusive lock that a concurrent session may time out on).
    assert!(r.probe(vec![big.clone()]).await.unwrap().is_empty());
    let (x, y) = tokio::join!(
        r.stage(plan(std::slice::from_ref(&big)), EventSink::channel().0),
        r.stage(plan(std::slice::from_ref(&big)), EventSink::channel().0),
    );
    x.unwrap();
    y.unwrap();
    assert_eq!(m.counters().staged_paths, 1);
    assert!(m.counters().staged_bytes > 16 << 20);
    assert_eq!(
        r.probe(vec![big.clone()]).await.unwrap(),
        BTreeSet::from([big])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn relay_between_machines() {
    if !have_nix() {
        return;
    }
    let env = Env::new();
    let home = env.path("home");
    let (a, b) = inputs(&env, &home).await;
    let relays = Relays::default();
    let src = env.home_source(&home);
    let (e1, m1) = env.machine(
        &format!(
            "ssh-ng://localhost?remote-store={}",
            env.path("r1").display()
        ),
        &env.options(),
        Arc::clone(&src),
        relays.clone(),
    );
    let (e2, m2) = env.machine(
        &format!("ssh://localhost?remote-store={}", env.path("r2").display()),
        &env.options(),
        src,
        relays.clone(),
    );
    relays.insert(e1.id(), m1.source());
    e1.remote()
        .unwrap()
        .stage(plan(&[a.clone(), b.clone()]), EventSink::channel().0)
        .await
        .unwrap();
    // `b` (and its reference `a`) from r1 to r2, through home.
    let relay = StagingPlan {
        closure: vec![a.clone(), b.clone()],
        missing: [&a, &b]
            .iter()
            .map(|p| StagePath {
                path: (*p).clone(),
                source: StageSource::Relay(e1.id()),
                nar_size: 0,
            })
            .collect(),
    };
    e2.remote()
        .unwrap()
        .stage(relay, EventSink::channel().0)
        .await
        .unwrap();
    assert_eq!(m2.counters().staged_paths, 2);
    assert_eq!(
        e2.remote()
            .unwrap()
            .probe(vec![a.clone(), b.clone()])
            .await
            .unwrap(),
        BTreeSet::from([a, b])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_on_connect_and_on_a_killed_remote() {
    if !have_nix() {
        return;
    }
    let env = Env::new();
    let home = env.path("home");
    let (a, b) = inputs(&env, &home).await;

    // A remote program that does not exist: `Lost(Connect)`.
    let drv = env
        .instantiate(&home, &drv_expr("t1", "echo ok > $out"))
        .await;
    let (exec, _) = env.machine(
        "ssh-ng://localhost?remote-program=/nonexistent/nix-daemon",
        &env.options(),
        env.home_source(&home),
        Relays::default(),
    );
    let (out, _) = run(&exec, job(&home, &drv, &[b.clone(), a.clone()])).await;
    match out {
        RunOutcome::Lost(l) => {
            assert_eq!(l.at, LostAt::Connect);
            assert!(
                l.reason.contains("cannot build on 'ssh-ng://localhost'"),
                "{}",
                l.reason
            );
        }
        o => panic!("{o:?}"),
    }

    // A remote killed mid-build: `Lost(Running)`.
    let pids = env.path("pids");
    let wrapper = env.path("wrap.sh");
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\necho $$ >> {}\nexec nix-daemon \"$@\"\n",
            pids.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        &wrapper,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    let long = env
        .instantiate(
            &home,
            &drv_expr(
                "long",
                "echo long-started; i=0; while [ $i -lt 100000000 ]; do i=$((i+1)); done; echo x > $out",
            ),
        )
        .await;
    let (exec, _) = env.machine(
        &format!(
            "ssh-ng://localhost?remote-program={}&remote-store={}",
            wrapper.display(),
            env.path("r1").display()
        ),
        &env.options(),
        env.home_source(&home),
        Relays::default(),
    );
    let pool = exec.pool();
    let grant = pool.acquire(pool.ticket(), Priority::Interactive, 1).await;
    let (sink, mut rx) = EventSink::channel();
    let fut = exec.run(job(&home, &long, &[b, a]), grant, sink);
    let task = tokio::spawn(fut);
    let mut seen = String::new();
    while !seen.contains("long-started") {
        match tokio::time::timeout(Duration::from_secs(60), rx.recv()).await {
            Ok(Some(BuildEvent::Log(b))) => seen.push_str(&String::from_utf8_lossy(&b)),
            Ok(Some(_)) => {}
            o => panic!("no build log: {o:?}"),
        }
    }
    for pid in std::fs::read_to_string(&pids).unwrap().split_whitespace() {
        let _ = std::process::Command::new("kill")
            .args(["-9", pid])
            .status();
    }
    let out = tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    match out {
        RunOutcome::Lost(l) => assert_eq!(l.at, LostAt::Running, "{}", l.reason),
        o => panic!("{o:?}"),
    }
}

async fn wait_pinned(m: &RemoteMachine, p: &StorePath, want: bool) {
    for _ in 0..200 {
        if m.pinned().await.contains(p) == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("pin of {p} never became {want}");
}

/// Pins keep a path alive across a remote GC until the rotation after the
/// last demand (§4.3).
async fn pin_lifetime(env: &Env, line: &str, root: &Path) {
    let home = env.path("home");
    let p = env
        .eval_path(&home, r#"builtins.toFile "pinned" "keep me""#)
        .await;
    let (exec, m) = env.machine(
        line,
        &env.options(),
        env.home_source(&home),
        Relays::default(),
    );
    let r = exec.remote().unwrap();
    r.stage(plan(std::slice::from_ref(&p)), EventSink::channel().0)
        .await
        .unwrap();
    r.pin(std::slice::from_ref(&p));
    wait_pinned(&m, &p, true).await;
    // The connections that added the path hold temp roots of their own.
    m.drain_idle();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let alive = || async { r.probe(vec![p.clone()]).await.unwrap().contains(&p) };

    env.gc(root).await;
    assert!(alive().await, "{line}: collected while pinned");
    m.drain_idle();
    // The first rotation keeps a pin made in the current generation.
    m.rotate_pins().await.unwrap();
    wait_pinned(&m, &p, true).await;
    env.gc(root).await;
    assert!(alive().await, "{line}: collected after one rotation");
    m.drain_idle();
    // No demand since: the next rotation drops it.
    m.rotate_pins().await.unwrap();
    wait_pinned(&m, &p, false).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    env.gc(root).await;
    assert!(!alive().await, "{line}: still there after unpinning");
}

#[tokio::test(flavor = "multi_thread")]
async fn pins_hold_until_rotation() {
    if !have_nix() {
        return;
    }
    let env = Env::new();
    let r1 = env.path("r1");
    let r2 = env.path("r2");
    tokio::time::timeout(Duration::from_secs(300), async {
        pin_lifetime(
            &env,
            &format!("ssh-ng://localhost?remote-store={}", r1.display()),
            &r1,
        )
        .await;
        pin_lifetime(
            &env,
            &format!("ssh://localhost?remote-store={}", r2.display()),
            &r2,
        )
        .await;
    })
    .await
    .unwrap();
}

/// An unprivileged `sshd` on a free localhost port, accepting one key for
/// the current user.
struct Sshd {
    _child: Child,
    port: u16,
    user_key: PathBuf,
    /// `ssh-ed25519 AAAA…`, base64-encoded as machines files want it.
    host_key_b64: String,
}

impl Sshd {
    async fn start(env: &Env) -> Option<Self> {
        let sshd = std::fs::canonicalize(which("sshd")?).ok()?;
        which("ssh")?;
        which("ssh-keygen")?;
        let d = env.path("sshd");
        std::fs::create_dir_all(&d).unwrap();
        for k in ["host", "user"] {
            let st = Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(d.join(k))
                .status()
                .await
                .ok()?;
            if !st.success() {
                return None;
            }
        }
        std::fs::copy(d.join("user.pub"), d.join("authorized_keys")).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .ok()?
            .local_addr()
            .ok()?
            .port();
        std::fs::write(
            d.join("sshd_config"),
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\nPidFile {d}/pid\n\
                 AuthorizedKeysFile {d}/authorized_keys\nStrictModes no\nUsePAM no\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\n",
                d = d.display()
            ),
        )
        .unwrap();
        let child = Command::new(&sshd)
            .arg("-f")
            .arg(d.join("sshd_config"))
            .args(["-D", "-e"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .ok()?;
        let mut up = false;
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if !up {
            return None;
        }
        let pubkey = std::fs::read_to_string(d.join("host.pub")).unwrap();
        let line: Vec<&str> = pubkey.split_whitespace().take(2).collect();
        Some(Self {
            _child: child,
            port,
            user_key: d.join("user"),
            host_key_b64: base64(line.join(" ").as_bytes()),
        })
    }
}

/// Standard base64 (the machines file's host-key column).
fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Real ssh: ControlMaster, the per-machine known-hosts file and key.
#[tokio::test(flavor = "multi_thread")]
async fn over_real_ssh() {
    if !have_nix() {
        return;
    }
    let env = Env::new();
    let Some(sshd) = Sshd::start(&env).await else {
        eprintln!("skipping: cannot start an unprivileged sshd");
        return;
    };
    // The remote login shell does not see the test's environment: wrap
    // the programs with it.
    let mut exports = String::new();
    for (k, v) in env.env() {
        exports.push_str(&format!(
            "export {}='{}'\n",
            k.to_string_lossy(),
            v.to_string_lossy()
        ));
    }
    let wrap = |name: &str, program: &str| -> PathBuf {
        let p = env.path(name);
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\n{exports}exec {} \"$@\"\n",
                which(program).unwrap().display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        p
    };
    let daemon = wrap("ssh-nix-daemon", "nix-daemon");
    let serve = wrap("ssh-nix-store", "nix-store");
    let mut opts = env.options();
    // Not the user's ssh configuration or agent.
    opts.ssh.extra_args = ["-F", "/dev/null", "-oIdentitiesOnly=yes"]
        .map(OsString::from)
        .to_vec();
    opts.ssh.control_persist = 2;
    let cols = format!(
        "x86_64-linux {} 2 1 - - {}",
        sshd.user_key.display(),
        sshd.host_key_b64
    );
    tokio::time::timeout(Duration::from_secs(300), async {
        let r1 = env.path("r1");
        let line = format!(
            "ssh-ng://127.0.0.1:{}?remote-program={}&remote-store={} {cols}",
            sshd.port,
            daemon.display(),
            r1.display()
        );
        build_and_fetch(&env, &line, &opts, &r1, true).await;
        // One shared session per machine: the ControlMaster socket.
        let sockets = std::fs::read_dir(env.path("ssh"))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_type().unwrap().is_socket())
            .count();
        assert!(sockets >= 1, "no ControlMaster socket");
        let r2 = env.path("r2");
        let line = format!(
            "ssh://127.0.0.1:{}?remote-program={}&remote-store={} {cols}",
            sshd.port,
            serve.display(),
            r2.display()
        );
        build_and_fetch(&env, &line, &opts, &r2, true).await;
        // Another host key: refused (strict checking), `Lost(Connect)`.
        let mut no_master = opts.clone();
        no_master.ssh.control_master = false;
        let other = base64(
            b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHYK1ehQ4rLhJtcrnk2Y6O9DgKN9w9mZ4oOVkfFGuTbr",
        );
        let line = format!(
            "ssh-ng://127.0.0.1:{}?remote-program={} x86_64-linux {} 1 1 - - {other}",
            sshd.port,
            daemon.display(),
            sshd.user_key.display(),
        );
        let (exec, _) = env.machine(&line, &no_master, Arc::new(NoSource), Relays::default());
        let err = exec
            .remote()
            .unwrap()
            .probe(vec![StorePath::from_parts(&[1; 20], "x").unwrap()])
            .await
            .unwrap_err();
        assert_eq!(err.at, LostAt::Connect, "{}", err.reason);
        assert!(err.reason.contains("cannot build on"), "{}", err.reason);
    })
    .await
    .unwrap();
}
