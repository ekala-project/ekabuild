//! Builds through the daemon socket (M3 WP7): tiny derivations whose
//! builder is the host's `sh` (reachable unsandboxed), on a temporary store.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::PathBuf;

use common::*;
use ekabuild_core::derivation::{
    Derivation, DerivationError, DerivationInputs, DerivationOutput, ExperimentalFeatures,
    InputNode, MaskedHashCache, Masker,
};
use ekabuild_core::{
    BuildFailureStatus, BuildOutcome, BuildSuccessStatus, ContentAddress, ContentAddressMethod,
    DerivedPath, Hash, HashAlgo, OutputsSpec, StoreDir, StorePath,
};
use ekabuild_wire::daemon::{
    AddTextToStoreRequest, BuildPathsRequest, Request, Response, StderrMessage,
};
use ekabuild_wire::worker::BuildMode;

/// An absolute path to `tool` from `PATH`, if there is one.
fn tool(tool: &str) -> Option<String> {
    std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .map(|d| std::path::Path::new(d).join(tool))
        .find(|p| p.exists())
        // Not canonicalised: a multi-call binary needs its name.
        .map(|p| p.to_string_lossy().into_owned())
}

/// An absolute `sh` from `PATH` (the dev shell's bash or the host's).
fn sh() -> String {
    for dir in std::env::var("PATH").unwrap_or_default().split(':') {
        let p = std::path::Path::new(dir).join("sh");
        if p.exists() {
            return p.canonicalize().unwrap().to_string_lossy().into_owned();
        }
    }
    "/bin/sh".to_owned()
}

/// Builds derivations with a builder script and registers them.
struct Drvs {
    store_dir: StoreDir,
    known: BTreeMap<StorePath, Derivation>,
    cache: MaskedHashCache,
}

impl Drvs {
    fn new(store_dir: StoreDir) -> Self {
        Self {
            store_dir,
            known: BTreeMap::new(),
            cache: MaskedHashCache::default(),
        }
    }

    /// An input-addressed derivation running `script` with `sh -c`,
    /// with `deps` as input derivations (their `out`), exported as `$dep0`, ….
    fn make(
        &mut self,
        name: &str,
        outputs: &[&str],
        script: &str,
        deps: &[&StorePath],
    ) -> Derivation {
        let mut env: BTreeMap<_, _> = [
            ("builder", sh()),
            ("name", name.to_owned()),
            ("system", "x86_64-linux".to_owned()),
        ]
        .into_iter()
        .map(|(k, v)| (k.as_bytes().into(), v.as_bytes().into()))
        .collect();
        let mut drvs = BTreeMap::new();
        for (i, d) in deps.iter().enumerate() {
            let dep = &self.known[*d];
            let DerivationOutput::InputAddressed { path } = &dep.outputs["out"] else {
                panic!()
            };
            env.insert(
                format!("dep{i}").as_bytes().into(),
                self.store_dir.display(path).as_bytes().into(),
            );
            drvs.insert((*d).clone(), InputNode::outputs(["out"]));
        }
        for o in outputs {
            env.insert(o.as_bytes().into(), b"".as_slice().into());
        }
        let mut drv = Derivation {
            name: name.to_owned(),
            outputs: outputs
                .iter()
                .map(|o| ((*o).to_owned(), DerivationOutput::Deferred))
                .collect(),
            inputs: DerivationInputs {
                srcs: BTreeSet::new(),
                drvs,
            },
            platform: b"x86_64-linux".as_slice().into(),
            builder: sh().as_bytes().into(),
            args: vec![b"-c".as_slice().into(), script.as_bytes().into()],
            env,
            structured_attrs: None,
        };
        let known = self.known.clone();
        let read = move |p: &StorePath| -> Result<Derivation, DerivationError> {
            known
                .get(p)
                .cloned()
                .ok_or_else(|| DerivationError::Read(p.to_string()))
        };
        let m = Masker {
            store_dir: &self.store_dir,
            read: &read,
            cache: &self.cache,
            xp: ExperimentalFeatures::default(),
        };
        m.fill_in_output_paths(&mut drv).unwrap();
        drv
    }

    async fn add(&mut self, c: &mut Client, drv: Derivation) -> StorePath {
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
        assert_eq!(p, drv.store_path(&self.store_dir).unwrap());
        self.known.insert(p.clone(), drv);
        p
    }

    /// A flat sha256 fixed-output derivation declaring the hash of
    /// `declared` and running `script`.
    fn make_fixed(&mut self, name: &str, declared: &str, script: &str) -> Derivation {
        let mut drv = self.make(name, &["out"], script, &[]);
        drv.outputs.insert(
            "out".to_owned(),
            DerivationOutput::CaFixed {
                ca: ContentAddress {
                    method: ContentAddressMethod::Flat,
                    hash: Hash::compute(HashAlgo::Sha256, declared.as_bytes()),
                },
            },
        );
        drv.env
            .insert(b"out".as_slice().into(), b"".as_slice().into());
        let known = self.known.clone();
        let read = move |p: &StorePath| -> Result<Derivation, DerivationError> {
            known
                .get(p)
                .cloned()
                .ok_or_else(|| DerivationError::Read(p.to_string()))
        };
        let m = Masker {
            store_dir: &self.store_dir,
            read: &read,
            cache: &self.cache,
            xp: ExperimentalFeatures::default(),
        };
        m.fill_in_output_paths(&mut drv).unwrap();
        drv
    }

    /// A floating content-addressed derivation (`__contentAddressed`,
    /// recursive sha256) running `script`.
    fn make_floating(&mut self, name: &str, script: &str) -> Derivation {
        let mut drv = self.make(name, &["out"], script, &[]);
        drv.outputs.insert(
            "out".to_owned(),
            DerivationOutput::CaFloating {
                method: ContentAddressMethod::NixArchive,
                algo: HashAlgo::Sha256,
            },
        );
        drv.env.insert(
            b"out".as_slice().into(),
            ekabuild_core::derivation::hash_placeholder("out")
                .as_bytes()
                .into(),
        );
        drv
    }

    /// Recompute the output paths after editing a derivation.
    fn refill(&self, drv: &mut Derivation) {
        let known = self.known.clone();
        let read = move |p: &StorePath| -> Result<Derivation, DerivationError> {
            known
                .get(p)
                .cloned()
                .ok_or_else(|| DerivationError::Read(p.to_string()))
        };
        let m = Masker {
            store_dir: &self.store_dir,
            read: &read,
            cache: &self.cache,
            xp: ExperimentalFeatures::default(),
        };
        m.fill_in_output_paths(drv).unwrap();
    }

    fn out(&self, drv: &StorePath, name: &str) -> StorePath {
        let DerivationOutput::InputAddressed { path } = &self.known[drv].outputs[name] else {
            panic!()
        };
        path.clone()
    }
}

fn all(drv: &StorePath) -> DerivedPath {
    DerivedPath::built(drv.clone(), OutputsSpec::All)
}

/// `BuildPathsWithResults`, returning the results and the build log lines.
async fn build(
    c: &mut Client,
    paths: Vec<DerivedPath>,
    mode: BuildMode,
) -> (
    Vec<ekabuild_core::KeyedBuildResult>,
    Vec<String>,
    Vec<String>,
) {
    let req = Request::BuildPathsWithResults(BuildPathsRequest { paths, mode });
    c.send(&req).await;
    let (msgs, err) = c.messages().await;
    assert!(err.is_none(), "{err:?}");
    let mut lines = Vec::new();
    let mut texts = Vec::new();
    for m in msgs {
        match m {
            StderrMessage::Result { fields, .. } => {
                for f in fields {
                    if let ekabuild_wire::daemon::Field::String(s) = f {
                        lines.push(s);
                    }
                }
            }
            StderrMessage::StartActivity { text, .. } if !text.is_empty() => texts.push(text),
            StderrMessage::Next(s) => texts.push(s),
            _ => {}
        }
    }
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
    (r, lines, texts)
}

fn read_file(d: &Daemon, p: &StorePath) -> String {
    std::fs::read_to_string(PathBuf::from(d.store_dir.display(p))).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn builds_a_chain_and_logs() {
    let d = Daemon::start(&["--force-trusted"], "sandbox = false\nmax-jobs = 2\n");
    let mut c = d.connect().await;
    let mut drvs = Drvs::new(d.store_dir.clone());

    let dep = drvs.make("dep", &["out"], "echo hello from dep; echo dep > $out", &[]);
    let dep = drvs.add(&mut c, dep).await;
    let top = drvs.make(
        "top",
        &["out", "dev"],
        "echo building top; read x < $dep0; echo $x-top > $out; echo $out > $dev",
        &[&dep],
    );
    let top = drvs.add(&mut c, top).await;

    // QueryMissing: both will be built.
    let Response::Missing(m) = c
        .call(&Request::QueryMissing(vec![all(&top)]))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(m.will_build, BTreeSet::from([dep.clone(), top.clone()]));

    let (r, lines, texts) = build(&mut c, vec![all(&top)], BuildMode::Normal).await;
    assert_eq!(r.len(), 1);
    let BuildOutcome::Success(s) = &r[0].result.outcome else {
        panic!("{:?}", r[0].result)
    };
    assert_eq!(s.status, BuildSuccessStatus::Built);
    let out = drvs.out(&top, "out");
    let dev = drvs.out(&top, "dev");
    assert_eq!(s.built_outputs["out"].out_path, out);
    assert_eq!(s.built_outputs["dev"].out_path, dev);
    assert!(c.is_valid(&out).await);
    assert_eq!(read_file(&d, &out), "dep-top\n");
    assert_eq!(
        read_file(&d, &dev),
        format!("{}\n", d.store_dir.display(&out))
    );
    assert!(lines.contains(&"hello from dep".to_owned()), "{lines:?}");
    assert!(lines.contains(&"building top".to_owned()), "{lines:?}");
    assert!(
        texts.contains(&format!("building '{}'", d.store_dir.display(&top))),
        "{texts:?}"
    );

    // References: `dev` refers to `out`, `out` to nothing.
    let Response::PathInfo(Some(info)) =
        c.call(&Request::QueryPathInfo(dev.clone())).await.unwrap()
    else {
        panic!()
    };
    assert!(info.references.contains(&out));

    // The log file, in upstream's layout.
    let base = top.base_name();
    let log = d
        .root()
        .join("var/log/nix/drvs")
        .join(&base[..2])
        .join(format!("{}.bz2", &base[2..]));
    let mut text = String::new();
    bzip2::read::BzDecoder::new(std::fs::File::open(&log).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, "building top\n");

    // Already valid now.
    let (r, _, _) = build(&mut c, vec![all(&top)], BuildMode::Normal).await;
    let BuildOutcome::Success(s) = &r[0].result.outcome else {
        panic!()
    };
    assert_eq!(s.status, BuildSuccessStatus::AlreadyValid);

    // `--check` rebuilds and compares: deterministic.
    let (r, _, texts) = build(&mut c, vec![all(&dep)], BuildMode::Check).await;
    assert!(
        matches!(r[0].result.outcome, BuildOutcome::Success(_)),
        "{:?}",
        r[0].result
    );
    assert!(
        texts.contains(&format!(
            "checking outputs of '{}'",
            d.store_dir.display(&dep)
        )),
        "{texts:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn failures_report_the_log_tail() {
    let d = Daemon::start(&["--force-trusted"], "sandbox = false\n");
    let mut c = d.connect().await;
    let mut drvs = Drvs::new(d.store_dir.clone());
    let bad = drvs.make("bad", &["out"], "echo one; echo two; exit 3", &[]);
    let bad = drvs.add(&mut c, bad).await;

    let (r, _, _) = build(&mut c, vec![all(&bad)], BuildMode::Normal).await;
    let BuildOutcome::Failure(f) = &r[0].result.outcome else {
        panic!()
    };
    // Unsandboxed builds fail transiently (`isSandboxed` of an IA drv is
    // true, so this is permanent).
    assert_eq!(f.status, BuildFailureStatus::PermanentFailure);
    assert!(f.msg.contains("failed with exit code 3"), "{}", f.msg);
    assert!(
        f.msg.contains("one\n") && f.msg.contains("two"),
        "{}",
        f.msg
    );

    // `BuildPaths` re-throws the failure as the operation's error.
    let e = c
        .call(&Request::BuildPaths(BuildPathsRequest {
            paths: vec![all(&bad)],
            mode: BuildMode::Normal,
        }))
        .await
        .unwrap_err();
    assert!(e.msg.contains("failed with exit code 3"), "{}", e.msg);

    // keep-failed keeps the build directory and says so.
    c.call(&Request::SetOptions(
        ekabuild_wire::daemon::ClientSettings {
            keep_failed: true,
            max_build_jobs: 1,
            verbosity: ekabuild_wire::daemon::Verbosity::Info,
            ..ekabuild_wire::daemon::ClientSettings::default()
        },
    ))
    .await
    .unwrap();
    let (r, _, texts) = build(&mut c, vec![all(&bad)], BuildMode::Normal).await;
    assert!(
        matches!(r[0].result.outcome, BuildOutcome::Failure(_)),
        "{:?}",
        r[0].result
    );
    let note = texts
        .iter()
        .find(|t| t.contains("keeping build directory"))
        .unwrap_or_else(|| panic!("{texts:?}"));
    let kept = note.split('"').nth(1).unwrap();
    assert!(std::path::Path::new(kept).is_dir(), "{kept}");
}

#[tokio::test(flavor = "multi_thread")]
async fn post_build_hook_runs() {
    let d = Daemon::start(&["--force-trusted"], "sandbox = false\n");
    let hook = d.root().join("hook.sh");
    let dest = d.root().join("hook-out");
    std::fs::write(
        &hook,
        format!(
            "#!{}\necho \"$DRV_PATH $OUT_PATHS\" > {}\nprintf %s \"$NIX_CONFIG\" > {}.conf\n\
             echo hook says hi\n",
            sh(),
            dest.display(),
            dest.display()
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut c = d.connect().await;
    c.call(&set_options(&[("post-build-hook", hook.to_str().unwrap())]))
        .await
        .unwrap();
    let mut drvs = Drvs::new(d.store_dir.clone());
    let x = drvs.make("x", &["out"], "echo x > $out", &[]);
    let x = drvs.add(&mut c, x).await;
    let (r, lines, _) = build(&mut c, vec![all(&x)], BuildMode::Normal).await;
    assert!(
        matches!(r[0].result.outcome, BuildOutcome::Success(_)),
        "{:?}",
        r[0].result
    );
    assert!(lines.contains(&"hook says hi".to_owned()), "{lines:?}");
    assert_eq!(
        std::fs::read_to_string(&dest).unwrap(),
        format!(
            "{} {}\n",
            d.store_dir.display(&x),
            d.store_dir.display(&drvs.out(&x, "out"))
        )
    );
    // Upstream passes every setting (`globalConfig.toKeyValue()`),
    // including the client's override, and no ekabuild-only setting.
    let conf = std::fs::read_to_string(d.root().join("hook-out.conf")).unwrap();
    let lines: Vec<&str> = conf.lines().collect();
    assert!(
        lines.contains(&format!("post-build-hook = {}", hook.display()).as_str()),
        "{conf}"
    );
    assert!(lines.contains(&"sandbox = false"), "{conf}");
    assert!(!conf.contains("cas-"), "{conf}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_secret_key_file_fails_the_build() {
    // Upstream reads `secret-key-files` when it signs an output
    // (`Store::signPathInfo`), so an unreadable key fails the build rather
    // than leaving the output unsigned (concern 247).
    let d = Daemon::start(
        &["--force-trusted"],
        "sandbox = false\nsecret-key-files = /nonexistent/ekabuild-test-key\n",
    );
    let mut c = d.connect().await;
    let mut drvs = Drvs::new(d.store_dir.clone());
    let x = drvs.make("x", &["out"], "echo x > $out", &[]);
    let x = drvs.add(&mut c, x).await;
    let e = c
        .call(&Request::BuildPaths(BuildPathsRequest {
            paths: vec![all(&x)],
            mode: BuildMode::Normal,
        }))
        .await
        .unwrap_err();
    assert!(
        e.msg.contains("opening file")
            && e.msg.contains("/nonexistent/ekabuild-test-key")
            && e.msg.contains("No such file or directory"),
        "{}",
        e.msg
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_build_derivation_needs_content_addressing() {
    let d = Daemon::start(&["--force-untrusted"], "sandbox = false\n");
    let mut c = d.connect().await;
    let mut drvs = Drvs::new(d.store_dir.clone());
    let x = drvs.make("x", &["out"], "echo x > $out", &[]);
    let path = x.store_path(&d.store_dir).unwrap();
    let raw = x
        .outputs
        .iter()
        .map(|(n, o)| {
            let r = o.to_raw(&d.store_dir, &x.name, n).unwrap();
            (
                n.clone(),
                ekabuild_wire::daemon::DerivationOutputRaw {
                    path: r.path,
                    hash_algo: r.hash_algo,
                    hash: r.hash,
                },
            )
        })
        .collect();
    let wire = ekabuild_wire::daemon::BasicDerivation {
        outputs: raw,
        input_srcs: BTreeSet::new(),
        platform: "x86_64-linux".into(),
        builder: sh(),
        args: vec!["-c".into(), "echo x > $out".into()],
        env: x
            .env
            .iter()
            .map(|(k, v)| {
                (
                    String::from_utf8(k.to_vec()).unwrap(),
                    String::from_utf8(v.to_vec()).unwrap(),
                )
            })
            .collect(),
    };
    let e = c
        .call(&Request::BuildDerivation(
            ekabuild_wire::daemon::BuildDerivationRequest {
                drv_path: path,
                drv: wire,
                mode: BuildMode::Normal,
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(
        e.msg,
        "you are not privileged to build input-addressed derivations"
    );
}

/// `fixed-slow-vs-bad` (NixOS/nix#15846): `bad`'s correct path is `slow`'s
/// declared output, locked by `slow`'s build that never ends. `bad` must
/// fail with the hash mismatch without taking that path, and the request
/// (no `keep-going`) must then cancel `slow` and return.
#[tokio::test(flavor = "multi_thread")]
async fn wrong_hash_fixed_output_does_not_wait_for_a_locked_correct_path() {
    let d = Daemon::start(&["--force-trusted"], "sandbox = false\nmax-jobs = 4\n");
    let mut c = d.connect().await;
    let mut drvs = Drvs::new(d.store_dir.clone());
    let slow = drvs.make_fixed(
        "fixed",
        "fixed",
        "echo slow-started; while :; do echo -n .; done",
    );
    let slow_out = slow.outputs["out"]
        .path(&d.store_dir, "fixed", "out")
        .unwrap()
        .unwrap();
    let slow = drvs.add(&mut c, slow).await;
    let bad = drvs.make_fixed(
        "fixed",
        "wrong",
        // Give `slow` time to start (`PATH` has no `sleep`).
        "i=0; while [ $i -lt 100000 ]; do i=$((i+1)); done; printf fixed > $out",
    );
    let bad = drvs.add(&mut c, bad).await;

    let (r, _, texts) = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        build(&mut c, vec![all(&slow), all(&bad)], BuildMode::Normal),
    )
    .await
    .expect("the build hangs");
    // `slow` was cancelled (no result); `bad` failed.
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].path, all(&bad));
    let BuildOutcome::Failure(f) = &r[0].result.outcome else {
        panic!("{r:?}")
    };
    assert!(
        f.msg.contains("hash mismatch in fixed-output derivation"),
        "{}",
        f.msg
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("building") && t.contains(&slow.to_string())),
        "{texts:?}"
    );
    // `bad`'s output was not moved to `slow`'s path.
    assert!(
        !PathBuf::from(d.store_dir.display(&slow_out)).exists(),
        "{}",
        d.store_dir.display(&slow_out)
    );
}

/// Whether the namespace sandbox works here and the builder (`sh`) is in
/// the host's `/nix/store` (bound in with `sandbox-paths = /nix/store`, as
/// upstream's functional tests do for a separate test store).
fn sandbox_usable() -> bool {
    if !sh().starts_with("/nix/store/") {
        eprintln!("SKIPPED: sh is not in /nix/store");
        return false;
    }
    // Where the daemon finds it too (built by `cargo test --workspace`).
    let helper =
        std::path::Path::new(env!("CARGO_BIN_EXE_ekabuildd")).with_file_name("ekabuild-sandbox");
    if !helper.exists() {
        eprintln!("SKIPPED: {} is not built", helper.display());
        return false;
    }
    let probe = ekabuild_sandbox::probe::KernelProbe::run(&helper);
    if !probe.sandbox_available() {
        eprintln!("SKIPPED: no namespace sandbox: {:?}", probe.problems());
        return false;
    }
    true
}

#[tokio::test(flavor = "multi_thread")]
async fn sandboxed_builds() {
    if !sandbox_usable() {
        return;
    }
    let d = Daemon::start(
        &["--force-trusted"],
        "sandbox = true\nsandbox-fallback = false\nsandbox-paths = /nix/store\nmax-jobs = 2\n",
    );
    let mut c = d.connect().await;
    let mut drvs = Drvs::new(d.store_dir.clone());
    let dep = drvs.make("dep", &["out"], "echo dep-content > $out", &[]);
    let dep = drvs.add(&mut c, dep).await;
    let script = r#"
        {
          echo "uid=$UID"
          echo "map=$(< /proc/self/uid_map)"
          echo "host=$(< /proc/sys/kernel/hostname)"
          echo "pwd=$PWD"
          echo "top=$NIX_BUILD_TOP"
          echo "pid=$$"
          n=0; while read -r l; do n=$((n+1)); done < /proc/net/dev; echo "netdevs=$((n-2))"
          echo "dep=$(< $dep0)"
          ( echo x > $dep0 ) 2>/dev/null && echo "depwrite=yes" || echo "depwrite=no"
          [ -e /etc/passwd ] && echo "passwd=yes"
        } > $out
    "#;
    let top = drvs.make("probe", &["out"], script, &[&dep]);
    let top = drvs.add(&mut c, top).await;
    let (r, _, texts) = build(&mut c, vec![all(&top)], BuildMode::Normal).await;
    assert!(
        matches!(r[0].result.outcome, BuildOutcome::Success { .. }),
        "{r:?} {texts:?}"
    );
    let out = read_file(&d, &drvs.out(&top, "out"));
    let f: BTreeMap<&str, &str> = out.lines().filter_map(|l| l.split_once('=')).collect();
    assert_eq!(f["uid"], "1000", "{out}");
    assert!(f["map"].trim_start().starts_with("1000 "), "{out}");
    assert_eq!(f["host"], "localhost", "{out}");
    assert_eq!(f["pwd"], "/build", "{out}");
    assert_eq!(f["top"], "/build", "{out}");
    assert_eq!(f["pid"], "1", "{out}");
    assert_eq!(f["netdevs"], "1", "only lo: {out}");
    assert_eq!(f["dep"], "dep-content", "{out}");
    assert_eq!(f["depwrite"], "no", "{out}");
    assert_eq!(f["passwd"], "yes", "{out}");
    // At the default verbosity no setup line reaches the client.
    assert!(
        !texts.iter().any(|t| t.contains("executing builder")),
        "{texts:?}"
    );
    // Concern 196: the setup lines upstream logs at `-vv` (chatty) and
    // `-vvv`/`-vvvv` (debug, vomit), at those levels.
    let set_verbosity = |v| {
        Request::SetOptions(ekabuild_wire::daemon::ClientSettings {
            max_build_jobs: 1,
            verbosity: v,
            ..ekabuild_wire::daemon::ClientSettings::default()
        })
    };
    c.call(&set_verbosity(ekabuild_wire::daemon::Verbosity::Chatty))
        .await
        .unwrap();
    let chatty = drvs.make("chatty", &["out"], "echo > $out", &[&dep]);
    let chatty = drvs.add(&mut c, chatty).await;
    let (_, _, texts) = build(&mut c, vec![all(&chatty)], BuildMode::Normal).await;
    let has = |texts: &[String], s: &str| texts.iter().any(|t| t.contains(s));
    assert!(
        has(&texts, "setting up chroot environment in \""),
        "{texts:?}"
    );
    assert!(has(&texts, "executing builder '"), "{texts:?}");
    assert!(has(&texts, "using builder args '-c "), "{texts:?}");
    assert!(!has(&texts, "sandbox setup: "), "{texts:?}");
    assert!(!has(&texts, "setting builder env variable"), "{texts:?}");
    c.call(&set_verbosity(ekabuild_wire::daemon::Verbosity::Vomit))
        .await
        .unwrap();
    let vomit = drvs.make("vomit", &["out"], "echo > $out", &[&dep]);
    let vomit = drvs.add(&mut c, vomit).await;
    let (_, _, texts) = build(&mut c, vec![all(&vomit)], BuildMode::Normal).await;
    let dep_out = d.store_dir.display(&drvs.out(&dep, "out"));
    assert!(
        has(
            &texts,
            &format!("sandbox setup: bind mounting \"{dep_out}\" to \"")
        ),
        "{texts:?}"
    );
    assert!(
        has(&texts, "sandbox setup: applied landlock sandboxing")
            || has(&texts, "sandbox setup: landlock"),
        "{texts:?}"
    );
    assert!(
        has(&texts, "setting builder env variable 'out'='"),
        "{texts:?}"
    );
    assert!(
        has(
            &texts,
            &format!(
                "builder process for '{}' finished",
                d.store_dir.display(&vomit)
            )
        ),
        "{texts:?}"
    );
    c.call(&set_verbosity(ekabuild_wire::daemon::Verbosity::Info))
        .await
        .unwrap();

    // The chroot is gone.
    let leftovers: Vec<_> = std::fs::read_dir(PathBuf::from(d.store_dir.as_str()))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".chroot"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    // `__noChroot` is refused with `sandbox = true`.
    let nc = drvs.make("nochroot", &["out"], "true; __noChroot=1; echo > $out", &[]);
    let mut nc = nc;
    nc.env
        .insert(b"__noChroot".as_slice().into(), b"1".as_slice().into());
    for (name, o) in nc.outputs.iter_mut() {
        *o = DerivationOutput::Deferred;
        nc.env.insert(name.as_bytes().into(), b"".as_slice().into());
    }
    drvs.refill(&mut nc);
    let nc = drvs.add(&mut c, nc).await;
    let (r, _, _) = build(&mut c, vec![all(&nc)], BuildMode::Normal).await;
    let BuildOutcome::Failure(f) = &r[0].result.outcome else {
        panic!("{r:?}")
    };
    assert!(f.msg.contains("'__noChroot' set"), "{f:?}");

    // A failing builder in the sandbox.
    let bad = drvs.make("bad", &["out"], "echo oops; exit 3", &[]);
    let bad = drvs.add(&mut c, bad).await;
    let (r, lines, _) = build(&mut c, vec![all(&bad)], BuildMode::Normal).await;
    assert!(
        matches!(&r[0].result.outcome, BuildOutcome::Failure(f) if f.status == BuildFailureStatus::PermanentFailure),
        "{r:?}"
    );
    assert!(lines.iter().any(|l| l == "oops"), "{lines:?}");
}

/// Concern 153 (`ca/issue-13247`): two floating content-addressed
/// derivations with the same output, built concurrently, used to race on
/// the shared final path: one deleted the other's unregistered tree while
/// it was being ingested ("not in canonical store form … mtime"). The
/// final path is now locked; every round must succeed with one path.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_floating_ca_builds_of_the_same_output() {
    let Some(mkdir) = tool("mkdir") else {
        eprintln!("skipped: no mkdir on PATH");
        return;
    };
    let d = Daemon::start(
        &["--force-trusted"],
        "sandbox = false\nmax-jobs = 8\nexperimental-features = ca-derivations\n",
    );
    let mut c = d.connect().await;
    let mut drvs = Drvs::new(d.store_dir.clone());
    let rounds = 12;
    for round in 0..rounds {
        // A directory with many files, so ingesting it takes a while.
        let body = format!(
            "{mkdir} $out; i=0; while [ $i -lt 300 ]; do echo round-{round}-$i > $out/f$i; \
             i=$((i+1)); done"
        );
        let mut paths = Vec::new();
        for k in 0..3 {
            let drv = drvs.make_floating("same-ca", &format!("# variant {k}\n{body}"));
            paths.push(all(&drvs.add(&mut c, drv).await));
        }
        let (r, lines, _) = tokio::time::timeout(
            std::time::Duration::from_secs(120),
            build(&mut c, paths.clone(), BuildMode::Normal),
        )
        .await
        .expect("the build hangs");
        assert_eq!(r.len(), paths.len(), "{r:?} {lines:?}");
        let mut outs = BTreeSet::new();
        for k in &r {
            let BuildOutcome::Success(s) = &k.result.outcome else {
                panic!("round {round}: {:?}", k.result)
            };
            outs.insert(s.built_outputs["out"].out_path.clone());
        }
        assert_eq!(outs.len(), 1, "round {round}: {outs:?}");
        let out = outs.into_iter().next().unwrap();
        let dir = PathBuf::from(d.store_dir.display(&out));
        assert_eq!(
            std::fs::read_to_string(dir.join("f299")).unwrap(),
            format!("round-{round}-299\n")
        );
    }
}

/// `--repair` by rebuilding (upstream `repair.sh`): with a broken CAS and
/// no substituters, `nix-store --verify --check-contents --repair`
/// rebuilds a corrupted output's deriver in repair mode, a repairing build
/// of a valid output repairs the rest of its closure (`repairClosure`),
/// and without a valid deriver the path cannot be repaired.
#[tokio::test(flavor = "multi_thread")]
async fn repair_rebuilds_from_the_deriver() {
    let d = Daemon::start(&["--force-trusted"], "sandbox = false\n");
    let mut c = d.connect().await;
    let mut drvs = Drvs::new(d.store_dir.clone());
    let dep = drvs.make("dep", &["out"], "echo dep > $out", &[]);
    let dep = drvs.add(&mut c, dep).await;
    let top = drvs.make("top", &["out"], "echo $dep0 > $out", &[&dep]);
    let top = drvs.add(&mut c, top).await;
    let (r, _, _) = build(&mut c, vec![all(&top)], BuildMode::Normal).await;
    assert!(
        matches!(r[0].result.outcome, BuildOutcome::Success(_)),
        "{r:?}"
    );
    let dep_out = drvs.out(&dep, "out");
    let top_out = drvs.out(&top, "out");
    assert_eq!(read_file(&d, &dep_out), "dep\n");

    corrupt_cas_packs(&d);
    let verify = |repair| {
        Request::VerifyStore(ekabuild_wire::daemon::VerifyStoreRequest {
            check_contents: true,
            repair,
        })
    };
    // `nix-store --verify --check-contents --repair`: the deriver is
    // rebuilt in repair mode.
    corrupt_file(&d, &dep_out, "", b"bad\n");
    let (log, r) = c.call_logged(&verify(true)).await;
    assert!(matches!(r.unwrap(), Response::Bool(false)), "{log}");
    assert!(log.contains("was modified!"), "{log}");
    assert_eq!(read_file(&d, &dep_out), "dep\n", "{log}");
    let mode = std::fs::metadata(PathBuf::from(d.store_dir.display(&dep_out)))
        .unwrap()
        .permissions();
    assert!(std::os::unix::fs::PermissionsExt::mode(&mode) & 0o222 == 0);
    let (log, r) = c.call_logged(&verify(false)).await;
    assert!(matches!(r.unwrap(), Response::Bool(false)), "{log}");

    // A repairing build of `top`, whose output is fine: `repairClosure`
    // rebuilds `dep`, which its output refers to.
    corrupt_file(&d, &dep_out, "", b"bad\n");
    let (r, _, texts) = build(&mut c, vec![all(&top)], BuildMode::Repair).await;
    assert!(
        matches!(r[0].result.outcome, BuildOutcome::Success(_)),
        "{r:?}"
    );
    assert_eq!(read_file(&d, &dep_out), "dep\n", "{texts:?}");
    assert_eq!(
        read_file(&d, &top_out),
        format!("{}\n", d.store_dir.display(&dep_out))
    );

    // Without a valid deriver: `cannot repair path`.
    drop(c);
    let mut c = d.connect().await;
    let Response::Gc(_) = c
        .call(&Request::CollectGarbage(ekabuild_wire::daemon::GcOptions {
            action: ekabuild_wire::worker::GcAction::DeleteSpecific,
            paths: ekabuild_wire::daemon::GcPaths::Specific {
                paths: [top.clone(), dep.clone()].into(),
                delete_referrers: false,
            },
            ignore_liveness: false,
            max_freed: u64::MAX,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(!c.is_valid(&dep).await);
    corrupt_file(&d, &dep_out, "", b"bad\n");
    let (log, r) = c.call_logged(&verify(true)).await;
    assert!(matches!(r.unwrap(), Response::Bool(true)), "{log}");
    assert!(
        log.contains(&format!(
            "cannot repair path '{}'",
            d.store_dir.display(&dep_out)
        )),
        "{log}"
    );
}

/// Decision 38 (concern 245): with `max-jobs = 1`, the slot is held through
/// registration, so the next build starts only once the outputs of the one
/// before are canonicalised (read-only), and released before the
/// post-build hook, so a hook may wait for the next build (holding the slot
/// through the hook, as upstream does, would deadlock here).
#[tokio::test(flavor = "multi_thread")]
async fn the_slot_is_held_through_registration_but_not_the_hook() {
    let (Some(sleep), Some(mkdir)) = (tool("sleep"), tool("mkdir")) else {
        eprintln!("no sleep or mkdir on PATH; skipping");
        return;
    };
    let d = Daemon::start(&["--force-trusted"], "sandbox = false\nmax-jobs = 1\n");
    let root = d.root();
    let started = root.join("a-started");
    let marker = root.join("b-ran");
    let mut drvs = Drvs::new(d.store_dir.clone());
    // Enough files that registering them takes a while.
    let a = drvs.make(
        "a",
        &["out"],
        &format!(
            "echo > {}; {mkdir} $out; i=0; while [ $i -lt 5000 ]; do echo $i > $out/f$i; i=$((i+1)); done",
            started.display()
        ),
        &[],
    );
    let a_out = d.store_dir.display(
        &a.outputs["out"]
            .path(&d.store_dir, "a", "out")
            .unwrap()
            .unwrap(),
    );
    let b = drvs.make(
        "b",
        &["out"],
        &format!(
            "[ -d {a_out} ] || {{ echo a is not built; exit 1; }}; \
             for f in {a_out} {a_out}/*; do if [ -w $f ]; then echo $f is writable: a is not registered; exit 1; fi; done; \
             echo > {}; echo b > $out",
            marker.display()
        ),
        &[],
    );
    let hook = root.join("hook.sh");
    std::fs::write(
        &hook,
        format!(
            "#!{sh}\ncase $DRV_PATH in *-a.drv) i=0; while [ ! -e {m} ]; do i=$((i+1)); [ $i -gt 600 ] && {{ echo b never ran; exit 1; }}; {sleep} 0.05; done;; esac\n",
            sh = sh(),
            m = marker.display(),
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut c1 = d.connect().await;
    c1.call(&set_options(&[("post-build-hook", hook.to_str().unwrap())]))
        .await
        .unwrap();
    let a = drvs.add(&mut c1, a).await;
    let mut c2 = d.connect().await;
    c2.call(&set_options(&[("post-build-hook", hook.to_str().unwrap())]))
        .await
        .unwrap();
    let b = drvs.add(&mut c2, b).await;
    let ta = tokio::spawn(async move { build(&mut c1, vec![all(&a)], BuildMode::Normal).await });
    // b is asked for only while a runs.
    for _ in 0..600 {
        if started.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(started.exists(), "a never started");
    let (rb, lb, _) = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        build(&mut c2, vec![all(&b)], BuildMode::Normal),
    )
    .await
    .expect("b hangs");
    assert!(
        matches!(rb[0].result.outcome, BuildOutcome::Success(_)),
        "{:?} {lb:?}",
        rb[0].result
    );
    let (ra, la, _) = tokio::time::timeout(std::time::Duration::from_secs(60), ta)
        .await
        .expect("a hangs")
        .unwrap();
    assert!(
        matches!(ra[0].result.outcome, BuildOutcome::Success(_)),
        "{:?} {la:?}",
        ra[0].result
    );
}

/// `build.sh`'s `-j1` FOD block (concern 245): x1's hash mismatch is found
/// in registration; the failure cancels x2 and x3 before the slot is free,
/// so neither starts (upstream never prints `building '…-x2.drv'`) and only
/// x1 fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_registration_cancels_the_next_build() {
    let d = Daemon::start(&["--force-trusted"], "sandbox = false\nmax-jobs = 1\n");
    let mut c = d.connect().await;
    let mut drvs = Drvs::new(d.store_dir.clone());
    let mut xs = Vec::new();
    for n in ["x1", "x2", "x3"] {
        let x = drvs.make_fixed(n, "wrong", &format!("printf {n} > $out"));
        xs.push(drvs.add(&mut c, x).await);
    }
    let (r, _, texts) = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        build(&mut c, xs.iter().map(all).collect(), BuildMode::Normal),
    )
    .await
    .expect("the build hangs");
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].path, all(&xs[0]));
    let BuildOutcome::Failure(f) = &r[0].result.outcome else {
        panic!("{r:?}")
    };
    assert!(
        f.msg.contains("hash mismatch in fixed-output derivation"),
        "{}",
        f.msg
    );
    for x in &xs[1..] {
        assert!(
            !texts
                .iter()
                .any(|t| t.contains("building") && t.contains(&x.to_string())),
            "{x} was started: {texts:?}"
        );
    }
}

/// Concern 66: each `actBuild` stops when its build ends (not when the
/// request does), and `actBuilds` counts it done right then
/// (`DerivationBuildingGoal::init`), before the dependent build starts; a
/// failed build counts as failed.
#[tokio::test(flavor = "multi_thread")]
async fn build_activities_end_per_build() {
    use ekabuild_wire::daemon::{ActivityType, Field, ResultType};
    let d = Daemon::start(&["--force-trusted"], "sandbox = false\nmax-jobs = 1\n");
    let mut c = d.connect().await;
    let mut drvs = Drvs::new(d.store_dir.clone());
    let dep = drvs.make("act-dep", &["out"], "echo dep > $out", &[]);
    let dep = drvs.add(&mut c, dep).await;
    let top = drvs.make(
        "act-top",
        &["out"],
        "read x < $dep0; echo $x > $out",
        &[&dep],
    );
    let top = drvs.add(&mut c, top).await;
    let bad = drvs.make("act-bad", &["out"], "exit 1", &[]);
    let bad = drvs.add(&mut c, bad).await;

    let run = |paths| {
        Request::BuildPathsWithResults(BuildPathsRequest {
            paths,
            mode: BuildMode::Normal,
        })
    };
    // Positions of the build starts and stops, and the `actBuilds`
    // progress `[done, expected, running, failed]` by position.
    let analyse = |msgs: &[StderrMessage]| {
        let mut builds_act = None;
        let mut build = BTreeMap::new();
        let mut events = Vec::new();
        let mut progress = Vec::new();
        for (i, m) in msgs.iter().enumerate() {
            match m {
                StderrMessage::StartActivity { id, ty, fields, .. } => {
                    if *ty == ActivityType::BUILDS {
                        builds_act = Some(*id);
                    } else if *ty == ActivityType::BUILD {
                        let Some(Field::String(p)) = fields.first() else {
                            panic!()
                        };
                        build.insert(*id, p.clone());
                        events.push((i, format!("start {p}")));
                    }
                }
                StderrMessage::StopActivity(id) => {
                    if let Some(p) = build.get(id) {
                        events.push((i, format!("stop {p}")));
                    }
                }
                StderrMessage::Result { id, ty, fields }
                    if Some(*id) == builds_act && *ty == ResultType::PROGRESS =>
                {
                    let v: Vec<u64> = fields
                        .iter()
                        .map(|f| match f {
                            Field::Int(n) => *n,
                            Field::String(_) | Field::Json(_) => panic!(),
                        })
                        .collect();
                    progress.push((i, v));
                }
                _ => {}
            }
        }
        (events, progress)
    };

    let req = run(vec![all(&top)]);
    c.send(&req).await;
    let (msgs, err) = c.messages().await;
    assert!(err.is_none(), "{err:?}");
    let _ = Response::read(
        req.op(),
        &c.ctx,
        &mut c.r,
        ekabuild_wire::aio::ReadLimits::default(),
    )
    .await
    .unwrap();
    let (events, progress) = analyse(&msgs);
    let (dep_s, top_s) = (d.store_dir.display(&dep), d.store_dir.display(&top));
    let order: Vec<&str> = events.iter().map(|(_, e)| e.as_str()).collect();
    assert_eq!(
        order,
        [
            format!("start {dep_s}"),
            format!("stop {dep_s}"),
            format!("start {top_s}"),
            format!("stop {top_s}"),
        ],
    );
    // After `dep`'s stop and before `top`'s start: one build done.
    let (dep_stop, top_start) = (events[1].0, events[2].0);
    assert!(
        progress
            .iter()
            .any(|(i, v)| *i > dep_stop && *i < top_start && v[0] == 1 && v[2] == 0),
        "{progress:?}"
    );
    let last = &progress.last().unwrap().1;
    assert_eq!((last[0], last[2], last[3]), (2, 0, 0), "{progress:?}");

    let req = run(vec![all(&bad)]);
    c.send(&req).await;
    let (msgs, err) = c.messages().await;
    assert!(err.is_none(), "{err:?}");
    let _ = Response::read(
        req.op(),
        &c.ctx,
        &mut c.r,
        ekabuild_wire::aio::ReadLimits::default(),
    )
    .await
    .unwrap();
    let (events, progress) = analyse(&msgs);
    let stop = events
        .iter()
        .find(|(_, e)| e.starts_with("stop"))
        .unwrap()
        .0;
    assert!(
        progress
            .iter()
            .any(|(i, v)| *i > stop && v[3] == 1 && v[2] == 0),
        "{progress:?}"
    );
}

/// Decision 40 (c), concern 65: an explicit client `cores` is the builder's
/// `NIX_BUILD_CORES` (upstream `build-cores.sh`) only within the build's
/// grant of `build-cpus` tokens, so it never oversubscribes them.
#[tokio::test(flavor = "multi_thread")]
async fn explicit_cores_stay_within_build_cpus() {
    let d = Daemon::start(&["--force-trusted"], "sandbox = false\nbuild-cpus = 2\n");
    let mut c = d.connect().await;
    let mut drvs = Drvs::new(d.store_dir.clone());
    for (name, cores, want) in [("one", 1, "1"), ("eight", 8, "2"), ("all", 0, "2")] {
        c.call(&Request::SetOptions(
            ekabuild_wire::daemon::ClientSettings {
                build_cores: cores,
                use_substitutes: true,
                max_build_jobs: 1,
                verbosity: ekabuild_wire::daemon::Verbosity::Info,
                ..ekabuild_wire::daemon::ClientSettings::default()
            },
        ))
        .await
        .unwrap();
        let x = drvs.make(name, &["out"], "echo $NIX_BUILD_CORES > $out", &[]);
        let x = drvs.add(&mut c, x).await;
        let (r, _, _) = build(&mut c, vec![all(&x)], BuildMode::Normal).await;
        assert!(
            matches!(r[0].result.outcome, BuildOutcome::Success(_)),
            "{:?}",
            r[0].result
        );
        assert_eq!(read_file(&d, &drvs.out(&x, "out")).trim(), want, "{name}");
    }
}

/// Determinate Nix's build provenance and named results (Decision 42 (i)):
/// with `experimental-features = provenance`, a local build's outputs get
/// a `build` record whose `next` is the provenance the derivation was
/// added with; a client with `stringly-results` gets `nix.build.result`
/// on the build's activity. A stock client sees neither.
#[tokio::test(flavor = "multi_thread")]
async fn builds_record_provenance_and_named_results() {
    use ekabuild_wire::daemon::{AddToStoreRequest, DumpFormat, Field};
    use ekabuild_wire::version::{
        FEATURE_NAMED_ACTIVITIES, FEATURE_PROVENANCE, FEATURE_STRINGLY_RESULTS,
    };
    let d = Daemon::start(
        &["--force-trusted"],
        "sandbox = false\nexperimental-features = provenance\nhost-name = test-host\n\
         build-provenance-tags = {\"ci\": \"1\", \"team\": \"core\"}\n",
    );
    let det = ekabuild_wire::WorkerVersion::latest().with_features([
        FEATURE_PROVENANCE,
        FEATURE_NAMED_ACTIVITIES,
        FEATURE_STRINGLY_RESULTS,
    ]);
    let mut c = d.connect_with(&det).await;
    assert!(c.version.has_feature(FEATURE_STRINGLY_RESULTS));
    let mut drvs = Drvs::new(d.store_dir.clone());
    let drv = drvs.make("prov", &["out"], "echo hi > $out", &[]);
    let text = String::from_utf8(drv.to_aterm(&d.store_dir).unwrap()).unwrap();
    // As Determinate's evaluator adds a `.drv`: `AddToStore` (text) with
    // its provenance.
    let deriv = serde_json::json!({
        "type": "derivation",
        "meta": {"name": "prov"},
        "next": {
            "type": "flake",
            "flakeOutput": "packages.x86_64-linux.default",
            "pure": true,
            "next": null
        }
    });
    let req = Request::AddToStore(AddToStoreRequest {
        name: "prov.drv".into(),
        method: ContentAddressMethod::Text,
        hash_algo: HashAlgo::Sha256,
        references: drv.inputs.references(),
        repair: false,
        dump: DumpFormat::Flat,
        provenance: Some(deriv.to_string()),
    });
    let Response::ValidPathInfo(added) = c.call_framed(&req, text.as_bytes()).await.unwrap() else {
        panic!()
    };
    let drv_path = drv.store_path(&d.store_dir).unwrap();
    assert_eq!(added.path, drv_path);
    assert_eq!(added.info.provenance, Some(deriv.to_string()));
    drvs.known.insert(drv_path.clone(), drv);

    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: vec![all(&drv_path)],
        mode: BuildMode::Normal,
    });
    c.send(&req).await;
    let (msgs, err) = c.messages().await;
    assert!(err.is_none(), "{err:?}");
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
    assert!(matches!(r[0].result.outcome, BuildOutcome::Success(_)));
    let named: Vec<_> = msgs
        .iter()
        .filter_map(|m| match m {
            StderrMessage::ResultStringly { metadata, .. } => Some(metadata.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(named.len(), 1, "{msgs:?}");
    assert_eq!(named[0][0].0, "nix.build.result");
    let Field::Json(j) = &named[0][0].1 else {
        panic!("{named:?}")
    };
    // Determinate's `KeyedBuildResult` JSON (concern 423).
    let j: serde_json::Value = serde_json::from_str(j).unwrap();
    let out = drvs.out(&drv_path, "out");
    assert_eq!(j["success"], true, "{j}");
    assert_eq!(j["status"], "Built", "{j}");
    assert_eq!(j["timesBuilt"], 1, "{j}");
    assert!(j["startTime"].is_i64() && j["stopTime"].is_i64(), "{j}");
    assert_eq!(
        j["path"],
        serde_json::json!({"drvPath": drv_path.base_name(), "outputs": ["*"]})
    );
    assert_eq!(j["builtOutputs"]["out"]["outPath"], out.base_name(), "{j}");

    let Response::PathInfo(Some(info)) =
        c.call(&Request::QueryPathInfo(out.clone())).await.unwrap()
    else {
        panic!()
    };
    let p: serde_json::Value = serde_json::from_str(info.provenance.as_deref().unwrap()).unwrap();
    assert_eq!(
        p,
        serde_json::json!({
            "type": "build",
            "drv": drv_path.base_name(),
            "output": "out",
            "buildHost": "test-host",
            "system": "x86_64-linux",
            "tags": {"ci": "1", "team": "core"},
            "next": deriv,
        })
    );

    // A stock client: no provenance, and no stringly messages.
    let mut stock = d.connect().await;
    let Response::PathInfo(Some(info)) = stock
        .call(&Request::QueryPathInfo(out.clone()))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(info.provenance, None);
    let drv2 = drvs.make("prov2", &["out"], "echo there > $out", &[]);
    let drv2 = drvs.add(&mut stock, drv2).await;
    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: vec![all(&drv2)],
        mode: BuildMode::Normal,
    });
    stock.send(&req).await;
    let (msgs, err) = stock.messages().await;
    assert!(err.is_none(), "{err:?}");
    assert!(
        !msgs.iter().any(|m| matches!(
            m,
            StderrMessage::ResultStringly { .. } | StderrMessage::StartActivityStringly { .. }
        )),
        "{msgs:?}"
    );
    let _ = Response::read(
        req.op(),
        &stock.ctx,
        &mut stock.r,
        ekabuild_wire::aio::ReadLimits::default(),
    )
    .await
    .unwrap();
    // The output still gets its record (no `next`: added without one).
    let Response::PathInfo(Some(info)) = c
        .call(&Request::QueryPathInfo(drvs.out(&drv2, "out")))
        .await
        .unwrap()
    else {
        panic!()
    };
    let p: serde_json::Value = serde_json::from_str(info.provenance.as_deref().unwrap()).unwrap();
    assert_eq!(p["type"], "build");
    assert_eq!(p["next"], serde_json::Value::Null);
}

/// Decision 42 (d): with the one slot busy, a single-derivation
/// `BuildPaths` from a session that has just instantiated it
/// (evaluation-style traffic: an IFD) is admitted before an earlier
/// `BuildPaths` of several derivations (a plain `nix-build` of many),
/// which is not prioritised.
#[tokio::test(flavor = "multi_thread")]
async fn an_evaluation_blocking_build_is_admitted_first() {
    let Some(sleep) = tool("sleep") else {
        eprintln!("no sleep on PATH; skipping");
        return;
    };
    let d = Daemon::start(&["--force-trusted"], "sandbox = false\nmax-jobs = 1\n");
    let root = d.root();
    let started = root.join("gate-started");
    let release = root.join("release");
    let order = root.join("order");
    let mut drvs = Drvs::new(d.store_dir.clone());
    let gate = drvs.make(
        "gate",
        &["out"],
        &format!(
            "echo > {s}; i=0; while [ ! -e {r} ]; do i=$((i+1)); [ $i -gt 1200 ] && exit 1; {sleep} 0.05; done; echo gate >> {o}; echo > $out",
            s = started.display(),
            r = release.display(),
            o = order.display(),
        ),
        &[],
    );
    let step = |name: &str| format!("echo {name} >> {}; echo > $out", order.display());
    let x1 = drvs.make("x1", &["out"], &step("x1"), &[]);
    let x2 = drvs.make("x2", &["out"], &step("x2"), &[]);
    let y = drvs.make("y", &["out"], &step("y"), &[]);

    let mut ca = d.connect().await;
    let gate = drvs.add(&mut ca, gate).await;
    let ta = tokio::spawn(async move { build(&mut ca, vec![all(&gate)], BuildMode::Normal).await });
    for _ in 0..600 {
        if started.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(started.exists(), "the gate never started");

    // A plain `nix-build` of two attributes: adds, then one `BuildPaths`.
    let mut cb = d.connect().await;
    let x1 = drvs.add(&mut cb, x1).await;
    let x2 = drvs.add(&mut cb, x2).await;
    let tb = tokio::spawn(async move {
        cb.call(&Request::BuildPaths(BuildPathsRequest {
            paths: vec![all(&x1), all(&x2)],
            mode: BuildMode::Normal,
        }))
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    // An evaluator: instantiates one derivation, checks its output and
    // blocks on building it.
    let mut cc = d.connect().await;
    let y = drvs.add(&mut cc, y).await;
    assert!(!cc.is_valid(&drvs.out(&y, "out")).await);
    let tc = tokio::spawn(async move {
        cc.call(&Request::BuildPaths(BuildPathsRequest {
            paths: vec![all(&y)],
            mode: BuildMode::Normal,
        }))
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    std::fs::write(&release, "").unwrap();
    let t = std::time::Duration::from_secs(60);
    let (ra, la, _) = tokio::time::timeout(t, ta)
        .await
        .expect("the gate hangs")
        .unwrap();
    assert!(
        matches!(ra[0].result.outcome, BuildOutcome::Success(_)),
        "{:?} {la:?}",
        ra[0].result
    );
    tokio::time::timeout(t, tb)
        .await
        .expect("x hangs")
        .unwrap()
        .unwrap();
    tokio::time::timeout(t, tc)
        .await
        .expect("y hangs")
        .unwrap()
        .unwrap();
    let got: Vec<String> = std::fs::read_to_string(&order)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(got.len(), 4, "{got:?}");
    assert_eq!(&got[..2], ["gate", "y"], "{got:?}");
}

/// Concern 165: a client add of a path races the build that produces it.
/// Upstream serialises both on `<path>.lock` (the build holds it from the
/// start; the add waits, then finds the path valid and skips it). Whatever
/// the order, the store must stay consistent: the bytes on disk are the
/// ones the path's registered narHash names.
#[tokio::test(flavor = "multi_thread")]
async fn client_add_racing_a_build_of_the_same_path_stays_consistent() {
    let d = Daemon::start(&["--force-trusted"], "sandbox = false\nmax-jobs = 1\n");
    let mut c = d.connect().await;
    let mut drvs = Drvs::new(d.store_dir.clone());
    let Some(sleep) = tool("sleep") else {
        eprintln!("skipping: no sleep on PATH");
        return;
    };
    let drv = drvs.make(
        "raced",
        &["out"],
        &format!("{sleep} 3; echo built > $out"),
        &[],
    );
    let drv = drvs.add(&mut c, drv).await;
    let out = drvs.out(&drv, "out");

    let mut b = d.connect().await;
    let drv2 = drv.clone();
    let building =
        tokio::spawn(async move { build(&mut b, vec![all(&drv2)], BuildMode::Normal).await.0 });
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    // Another client adds the build's output path with other bytes.
    let nar = file_nar(b"added\n", false);
    let mut a = d.connect().await;
    let added = a
        .call_framed(&nar_req(info_for(out.clone(), &nar)), &nar)
        .await;
    let results = building.await.unwrap();
    eprintln!("add: {added:?}\nbuild: {:?}", results[0].result.outcome);

    let Response::PathInfo(Some(info)) =
        c.call(&Request::QueryPathInfo(out.clone())).await.unwrap()
    else {
        panic!("the output is not valid")
    };
    let on_disk = read_file(&d, &out);
    let disk_hash = Hash::compute(HashAlgo::Sha256, &file_nar(on_disk.as_bytes(), false));
    assert_eq!(
        info.nar_hash, disk_hash,
        "registered narHash does not match the bytes on disk ({on_disk:?})"
    );
    // Upstream's order: the build holds the lock, so its output wins and
    // the add finds the path valid.
    assert_eq!(
        on_disk, "built\n",
        "the add was not serialised behind the build"
    );
    assert!(added.is_ok(), "{added:?}");
}
