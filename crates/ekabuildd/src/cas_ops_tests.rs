//! CAS transfer between two ekabuildd instances (`docs/m5-design.md`
//! §2.4): home is a daemon over a relocated store in this process; the
//! builder is the `ekabuildd` binary built alongside (`--stdio --store
//! <root>`, a local-store machine). Skipped when the binary is not built.
//!
//! - staging sends only the objects the builder lacks (bytes measured);
//! - copy-back goes through the import gate: signed paths are imported,
//!   unsigned ones refused unless the machine is `trusted-unsigned`
//!   (Decision 33);
//! - the builder's inventory journal is followed, and its position survives
//!   a restart of the builder;
//! - against a stock `nix-daemon` builder, staging falls back to NARs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use ekabuild_config::machines::{BuilderPolicy, MachineTrust, parse_config};
use ekabuild_config::{DaemonSettings, NixPaths};
use ekabuild_core::{
    Hash, HashAlgo, Signature, StoreDir, StorePath, UnkeyedValidPathInfo, ValidPathInfo,
};
use ekabuild_nar::NarWriter;
use ekabuild_peer::remote::{
    Endpoint, EndpointOptions, MachineConfig, PathSource, Relays, RemoteMachine, RemoteSettings,
    executor,
};
use ekabuild_sched::executor::{EventSink, Executor, FetchError, ImportSink, TrustClass};
use ekabuild_sched::place::{Presence, StagePath, StageSource, StagingPlan};
use ekabuild_wire::client::{WorkerClient, WorkerClientConfig};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::remote_import::{DaemonImportSink, ImportGate, MachineImport};
use crate::state::Daemon;

/// The `ekabuildd` built alongside the tests (`target/<profile>/ekabuildd`).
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

fn which(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

fn key(seed: u8) -> (SigningKey, String) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = data_encoding::BASE64.encode(sk.verifying_key().as_bytes());
    (sk, pk)
}

fn pseudo(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = blake3::Hasher::new();
    h.update(&seed.to_le_bytes());
    h.finalize_xof().fill(&mut out);
    out
}

/// A directory NAR: a 2 MiB file (chunked; `edit` flips one byte of it)
/// and a small unique one.
fn tree_nar(edit: Option<usize>, unique: u64) -> Vec<u8> {
    let mut big = pseudo(2 << 20, 7);
    if let Some(at) = edit {
        big[at] ^= 0xff;
    }
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    for (name, data) in [("big", big), ("own", pseudo(3000, unique))] {
        w.entry(name.as_bytes()).unwrap();
        w.file(false, data.len() as u64).unwrap();
        w.write_all(&data).unwrap();
    }
    w.end_directory().unwrap();
    w.finish().unwrap()
}

/// An input-addressed path with `nar`.
fn ia(hash_char: char, name: &str, nar: &[u8]) -> ValidPathInfo {
    let mut info = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, nar));
    info.nar_size = nar.len() as u64;
    ValidPathInfo {
        path: StorePath::from_base_name(&format!("{}-{name}", hash_char.to_string().repeat(32)))
            .unwrap(),
        info,
    }
}

fn sign(info: &mut ValidPathInfo, name: &str, sk: &SigningKey) {
    let fp = crate::keys::fingerprint(&StoreDir::default(), info);
    info.info.sigs.insert(Signature {
        key_name: name.into(),
        sig: sk.sign(fp.as_bytes()).to_bytes().to_vec(),
    });
}

/// Temporary configuration, the home daemon and remote roots.
struct Env {
    dir: tempfile::TempDir,
    home: Arc<Daemon>,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = ekabuild_store::make_tree_writable(self.dir.path());
    }
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for d in ["conf", "home-dir", "home"] {
            std::fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        std::fs::write(
            dir.path().join("conf/nix.conf"),
            "build-users-group =\nsubstituters =\nrequire-sigs = false\n\
             experimental-features = nix-command\n",
        )
        .unwrap();
        let mut paths = NixPaths::from_vars(|_| None).unwrap();
        paths
            .relocate(&dir.path().join("home"), &BTreeMap::new())
            .unwrap();
        for d in [
            paths.real_store_dir.clone().unwrap(),
            paths.ekabuild_state_dir.clone(),
            paths.ekabuild_state_dir.join("tmp"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let store = ekabuild_store::Store::open(
            &paths.ekabuild_state_dir,
            ekabuild_store::StoreConfig::isolated(),
        )
        .unwrap();
        let settings = DaemonSettings {
            trusted_public_keys: vec![format!("cache-1:{}", key(1).1)],
            substituters: Vec::new(),
            ..DaemonSettings::default()
        };
        let subst = crate::subst::SubstPool::new(&settings, paths.store_dir.clone());
        let tmp = paths.ekabuild_state_dir.join("tmp");
        let home = Arc::new(Daemon::new(store, paths, settings, tmp, subst));
        Self { dir, home }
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

    /// The endpoint options of the test's machines.
    fn endpoint_options(&self, bin: &Path) -> EndpointOptions {
        let mut opts = EndpointOptions {
            env: self.env(),
            ekabuildd: bin.to_path_buf(),
            remote_options: crate::remote::remote_options(false),
            ..EndpointOptions::default()
        };
        opts.ssh.state_dir = self.path("ssh");
        opts
    }

    /// Add `info`'s NAR to home's store.
    fn add_home(&self, info: &ValidPathInfo, nar: &[u8]) {
        let roots: crate::add::Roots = Arc::new(self.home.temp_roots.session("test"));
        crate::add::add_nar_with_info(&self.home, &roots, info.clone(), nar, false).unwrap();
        assert!(self.home.is_valid(&info.path).unwrap());
    }

    /// The machine for `line`, with home as its staging source.
    fn machine(&self, line: &str, bin: &Path) -> (Arc<dyn Executor>, RemoteMachine) {
        let m = parse_machine(line);
        let opts = self.endpoint_options(bin);
        let cfg = MachineConfig::from_machine(
            &m,
            &BuilderPolicy::default(),
            &opts,
            StoreDir::default(),
            RemoteSettings {
                connect_timeout: Duration::from_secs(30),
                ..RemoteSettings::default()
            },
        )
        .unwrap();
        let home: Arc<dyn PathSource> = Arc::new(crate::remote::Home(Arc::downgrade(&self.home)));
        executor(cfg, home, Relays::default())
    }

    /// A worker connection to the machine of `line`, with its own command
    /// line (`ekabuildd --stdio --store <root>?system-features=… --option
    /// …`): the same shared `--stdio` server as the machine's sessions. A
    /// session with another store URI or option set would wait for that
    /// server's store lock (concern 151).
    async fn remote_client(
        &self,
        bin: &Path,
        line: &str,
    ) -> (WorkerClient<ChildStdout, ChildStdin>, Child) {
        let endpoint =
            Endpoint::for_machine(&parse_machine(line), &self.endpoint_options(bin)).unwrap();
        let (program, args) = endpoint.child_argv().unwrap().unwrap();
        let mut child = Command::new(program)
            .args(args)
            .envs(self.env())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (out, inp) = (child.stdout.take().unwrap(), child.stdin.take().unwrap());
        let mut cfg = WorkerClientConfig::default();
        cfg.version = cfg
            .version
            .with_features([ekabuild_wire::version::FEATURE_EKABUILD_CAS]);
        let c = WorkerClient::handshake(out, inp, cfg).await.unwrap();
        (c, child)
    }

    fn sink(&self, gate: &Arc<ImportGate>) -> Arc<dyn ImportSink> {
        let roots: crate::add::Roots = Arc::new(self.home.temp_roots.session("test-import"));
        Arc::new(DaemonImportSink::new(
            Arc::clone(&self.home),
            roots,
            Arc::clone(gate),
        ))
    }
}

fn parse_machine(line: &str) -> ekabuild_config::machines::Machine {
    let systems = BTreeSet::from(["x86_64-linux".to_owned()]);
    parse_config(&systems, line).unwrap().remove(0)
}

fn plan(paths: &[(&ValidPathInfo, StageSource)]) -> StagingPlan {
    StagingPlan {
        closure: paths.iter().map(|(i, _)| i.path.clone()).collect(),
        missing: paths
            .iter()
            .map(|(i, s)| StagePath {
                path: i.path.clone(),
                source: s.clone(),
                nar_size: i.info.nar_size,
            })
            .collect(),
    }
}

/// Waits until no shared `--stdio` server serves `root` any more (it exits
/// 3 s after its last session).
async fn wait_for_server_exit(root: &Path) {
    fn sockets(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("stdio-") && name.ends_with(".sock") {
                out.push(p);
            } else if e.file_type().is_ok_and(|t| t.is_dir()) && !p.ends_with("nix/store") {
                sockets(&p, out);
            }
        }
    }
    for _ in 0..200 {
        let mut v = Vec::new();
        sockets(root, &mut v);
        if v.is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the --stdio server of {} did not exit", root.display());
}

#[tokio::test(flavor = "multi_thread")]
async fn staging_copy_back_and_inventory_between_ekabuildds() {
    let Some(bin) = ekabuildd() else {
        return;
    };
    let env = Env::new();
    let root = env.path("r1");
    let line = format!("{} x86_64-linux - 1", root.display());
    let (exec, m) = env.machine(&line, &bin);
    let r = exec.remote().unwrap();

    // Staging: `a`, then `b` (a one-byte edit of `a`'s big file).
    let nar_a = tree_nar(None, 1);
    let nar_b = tree_nar(Some(1 << 20), 2);
    let a = ia('a', "a", &nar_a);
    let b = ia('b', "b", &nar_b);
    env.add_home(&a, &nar_a);
    env.add_home(&b, &nar_b);
    r.stage(plan(&[(&a, StageSource::Home)]), EventSink::channel().0)
        .await
        .unwrap();
    let c1 = m.counters();
    assert_eq!((c1.staged_paths, c1.cas_staged_paths), (1, 1), "{c1:?}");
    // The first copy costs about the NAR (zstd may shrink it a little).
    assert!(c1.staged_bytes > nar_a.len() as u64 / 2, "{c1:?}");
    r.stage(plan(&[(&b, StageSource::Home)]), EventSink::channel().0)
        .await
        .unwrap();
    let c2 = m.counters();
    assert_eq!(c2.cas_staged_paths, 2, "{c2:?}");
    let delta = c2.staged_bytes - c1.staged_bytes;
    // Only the new objects: a few chunks, the directory, the blob index,
    // the manifest; not the 2 MiB NAR.
    assert!(
        delta < nar_b.len() as u64 / 10,
        "staging b sent {delta} bytes for a {} byte NAR",
        nar_b.len()
    );
    eprintln!(
        "CAS staging: a {} bytes for a {} byte NAR; b {delta} bytes for {}",
        c1.staged_bytes,
        nar_a.len(),
        nar_b.len()
    );
    assert!(r.stats().dedup > 0.0, "{:?}", r.stats());
    assert_eq!(
        r.probe(vec![a.path.clone(), b.path.clone()]).await.unwrap(),
        BTreeSet::from([a.path.clone(), b.path.clone()])
    );

    // Inventory: the journal lists both; a later path arrives as a delta.
    assert_eq!(m.sync_inventory().await.unwrap(), Some(2));
    let (epoch, seq) = m.inventory_position().unwrap();
    let ttl = Duration::from_secs(600);
    let now = tokio::time::Instant::now();
    assert_eq!(r.inventory().presence(&b.path, ttl, now), Presence::Present);

    // Copy-back: paths valid only on the builder, sharing chunks with home.
    let (sk1, _) = key(1);
    let nar_s = tree_nar(Some(5), 3);
    let mut s = ia('c', "signed", &nar_s);
    sign(&mut s, "cache-1", &sk1);
    let nar_u = tree_nar(Some(9), 4);
    let u = ia('d', "unsigned", &nar_u);
    {
        let (mut c, _child) = env.remote_client(&bin, &line).await;
        assert!(c.has_cas());
        for (i, n) in [(&s, &nar_s), (&u, &nar_u)] {
            c.add_to_store_nar(i, n.as_slice(), false, true)
                .await
                .unwrap();
        }
        // The journal as the builder serves it.
        let d = c.inventory_since(epoch, seq).await.unwrap();
        assert!(!d.full);
        assert_eq!(d.epoch, epoch);
        assert_eq!(
            d.added.iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([&s.path, &u.path])
        );
    }
    assert_eq!(m.sync_inventory().await.unwrap(), Some(4));
    let now = tokio::time::Instant::now();
    assert_eq!(r.inventory().presence(&u.path, ttl, now), Presence::Present);

    let gate = Arc::new(ImportGate::for_daemon(&env.home));
    gate.set_machine(
        exec.id(),
        MachineImport::new(m.uri(), MachineTrust::Trusted),
    );
    let before = m.counters();
    r.fetch(vec![s.path.clone()], env.sink(&gate))
        .await
        .unwrap();
    assert!(env.home.is_valid(&s.path).unwrap());
    let after = m.counters();
    assert_eq!(after.cas_fetched_paths, 1, "{after:?}");
    let got = after.fetched_bytes - before.fetched_bytes;
    assert!(
        got < nar_s.len() as u64 / 10,
        "copy-back received {got} bytes for a {} byte NAR",
        nar_s.len()
    );
    eprintln!("CAS copy-back: {got} bytes for a {} byte NAR", nar_s.len());
    assert_eq!(gate.counts().by_signature, 1, "{:?}", gate.counts());
    // Unsigned, from a strict machine: refused, nothing valid.
    let err = r
        .fetch(vec![u.path.clone()], env.sink(&gate))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, FetchError::Rejected(msg) if msg.contains("lacks a valid signature")),
        "{err:?}"
    );
    assert!(!env.home.is_valid(&u.path).unwrap());
    // The same machine explicitly opted out: imported (with a warning).
    gate.set_machine(
        exec.id(),
        MachineImport::new(m.uri(), MachineTrust::TrustedUnsigned),
    );
    r.fetch(vec![u.path.clone()], env.sink(&gate))
        .await
        .unwrap();
    assert!(env.home.is_valid(&u.path).unwrap());
    let n = gate.counts();
    assert_eq!((n.by_signature, n.unsigned, n.rejected), (1, 1, 1), "{n:?}");
    assert_eq!(m.counters().cas_fetched_paths, 2);

    // A restart of the builder: the journal and its epoch persist, so the
    // orchestrator's position still gives a delta.
    let (epoch, seq) = m.inventory_position().unwrap();
    m.drain_idle();
    wait_for_server_exit(&root).await;
    let (mut c, _child) = env.remote_client(&bin, &line).await;
    let d = c.inventory_since(epoch, seq).await.unwrap();
    assert!(!d.full, "{d:?}");
    assert_eq!((d.epoch, d.seq), (epoch, seq));
    assert!(d.added.is_empty() && d.removed.is_empty());
    let full = c.inventory_since(0, 0).await.unwrap();
    assert!(full.full);
    assert_eq!(full.added.len(), 4);
}

/// A stock `nix-daemon` builder does not negotiate `ekabuild-cas-1`:
/// staging falls back to NARs.
#[tokio::test(flavor = "multi_thread")]
async fn stock_builder_gets_nars() {
    let Some(bin) = ekabuildd() else {
        return;
    };
    if which("nix-daemon").is_none() {
        eprintln!("skipping: nix-daemon is not on PATH");
        return;
    }
    let env = Env::new();
    let root = env.path("stock");
    let (exec, m) = env.machine(
        &format!(
            "ssh-ng://localhost?remote-store={} x86_64-linux - 1",
            root.display()
        ),
        &bin,
    );
    let r = exec.remote().unwrap();
    let nar = tree_nar(None, 1);
    let a = ia('a', "a", &nar);
    env.add_home(&a, &nar);
    r.stage(plan(&[(&a, StageSource::Home)]), EventSink::channel().0)
        .await
        .unwrap();
    let c = m.counters();
    assert_eq!((c.staged_paths, c.cas_staged_paths), (1, 0), "{c:?}");
    assert_eq!(c.staged_bytes, nar.len() as u64);
    assert_eq!(
        r.probe(vec![a.path.clone()]).await.unwrap(),
        BTreeSet::from([a.path.clone()])
    );
    // No journal to follow either.
    assert_eq!(m.sync_inventory().await.unwrap(), None);
    assert_eq!(exec.class(), TrustClass::Trusted);
}
