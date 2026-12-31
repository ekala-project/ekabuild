//! Recursive Nix and `builder-rpc-v0` (M3c WP10): a build waits while the
//! test talks to its `.nix-socket` as the builder's `nix` would, then
//! finishes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::*;
use ekabuild_core::derivation::{
    Derivation, DerivationError, DerivationInputs, DerivationOutput, ExperimentalFeatures,
    MaskedHashCache, Masker,
};
use ekabuild_core::{
    BuildOutcome, ContentAddressMethod, DerivedPath, HashAlgo, KeyedBuildResult, OutputsSpec,
    SingleDerivedPath, StoreDir, StorePath,
};
use ekabuild_wire::WorkerVersion;
use ekabuild_wire::daemon::{
    AddTextToStoreRequest, AddToStoreRequest, AddToStoreScanningRequest, BuildPathsRequest,
    DumpFormat, Request, Response, SubmitOutputRequest,
};
use ekabuild_wire::version::{
    FEATURE_ADD_TO_STORE_SCANNING, FEATURE_DISABLE_SET_OPTIONS, FEATURE_SUBMIT_OUTPUT,
};
use ekabuild_wire::worker::BuildMode;

const XP: &str =
    "experimental-features = nix-command recursive-nix ca-derivations dynamic-derivations\n";

fn sh() -> String {
    for dir in std::env::var("PATH").unwrap_or_default().split(':') {
        let p = Path::new(dir).join("sh");
        if p.exists() {
            return p.canonicalize().unwrap().to_string_lossy().into_owned();
        }
    }
    "/bin/sh".to_owned()
}

/// The client a builder's `nix` is (`RemoteStore::initConnection`).
fn builder_client_version() -> WorkerVersion {
    WorkerVersion::latest().with_features([
        FEATURE_DISABLE_SET_OPTIONS,
        FEATURE_ADD_TO_STORE_SCANNING,
        FEATURE_SUBMIT_OUTPUT,
    ])
}

/// The builder: report `NIX_REMOTE`, wait for the test, then run `then`.
fn script(report: &Path, go: &Path, then: &str) -> String {
    format!(
        "echo \"$NIX_REMOTE\" > {r}; while [ ! -e {g} ]; do :; done; {then}",
        r = report.display(),
        g = go.display(),
    )
}

fn derivation(
    sd: &StoreDir,
    name: &str,
    out: DerivationOutput,
    script: &str,
    features: &str,
) -> Derivation {
    let mut env: BTreeMap<_, _> = [
        ("builder", sh()),
        ("name", name.to_owned()),
        ("system", "x86_64-linux".to_owned()),
        ("requiredSystemFeatures", features.to_owned()),
    ]
    .into_iter()
    .map(|(k, v)| (k.as_bytes().into(), v.as_bytes().into()))
    .collect();
    let ia = matches!(out, DerivationOutput::Deferred);
    if ia {
        env.insert(b"out".as_slice().into(), b"".as_slice().into());
    }
    let mut drv = Derivation {
        name: name.to_owned(),
        outputs: BTreeMap::from([("out".to_owned(), out)]),
        inputs: DerivationInputs {
            srcs: BTreeSet::new(),
            drvs: BTreeMap::new(),
        },
        platform: b"x86_64-linux".as_slice().into(),
        builder: sh().as_bytes().into(),
        args: vec![b"-c".as_slice().into(), script.as_bytes().into()],
        env,
        structured_attrs: None,
    };
    if ia {
        let read = |p: &StorePath| -> Result<Derivation, DerivationError> {
            Err(DerivationError::Read(p.to_string()))
        };
        let cache = MaskedHashCache::default();
        Masker {
            store_dir: sd,
            read: &read,
            cache: &cache,
            xp: ExperimentalFeatures::default(),
        }
        .fill_in_output_paths(&mut drv)
        .unwrap();
    }
    drv
}

async fn add_drv(c: &mut Client, sd: &StoreDir, drv: &Derivation) -> StorePath {
    let Response::Path(p) = c
        .call(&Request::AddTextToStore(AddTextToStoreRequest {
            name: format!("{}.drv", drv.name),
            text: String::from_utf8(drv.to_aterm(sd).unwrap()).unwrap(),
            references: drv.inputs.references(),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    p
}

/// Start building `drv` on `c`; the task returns its results.
fn spawn_build(
    mut c: Client,
    drv: StorePath,
) -> tokio::task::JoinHandle<Result<Vec<KeyedBuildResult>, String>> {
    tokio::spawn(async move {
        match c
            .call(&Request::BuildPathsWithResults(BuildPathsRequest {
                paths: vec![DerivedPath::built(drv, OutputsSpec::All)],
                mode: BuildMode::Normal,
            }))
            .await
        {
            Ok(Response::KeyedBuildResults(r)) => Ok(r),
            Ok(r) => Err(format!("{r:?}")),
            Err(e) => Err(e.msg),
        }
    })
}

/// Wait for the builder to report its `NIX_REMOTE`; the socket path.
async fn wait_report(report: &Path) -> PathBuf {
    let t0 = Instant::now();
    loop {
        if let Ok(s) = std::fs::read_to_string(report)
            && let Some(line) = s.strip_suffix('\n')
        {
            return PathBuf::from(line.strip_prefix("unix://").expect(line));
        }
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "the builder did not start"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn nar_add(name: &str, nar: &[u8]) -> (Request, Vec<u8>) {
    (
        Request::AddToStore(AddToStoreRequest {
            name: name.to_owned(),
            method: ContentAddressMethod::NixArchive,
            hash_algo: HashAlgo::Sha256,
            references: BTreeSet::new(),
            repair: false,
            dump: DumpFormat::Nar,
            provenance: None,
        }),
        nar.to_vec(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn recursive_nix_socket_is_restricted_and_tracks_added_paths() {
    let d = Daemon::start(&["--force-trusted"], &format!("sandbox = false\n{XP}"));
    let sd = d.store_dir.clone();
    let mut c = d.connect().await;
    // A valid path outside the build's closure.
    let Response::Path(outside) = c
        .call(&Request::AddTextToStore(AddTextToStoreRequest {
            name: "outside".into(),
            text: "outside".into(),
            references: BTreeSet::new(),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let (report, go) = (d.root().join("report"), d.root().join("go"));
    let drv = derivation(
        &sd,
        "rec",
        DerivationOutput::Deferred,
        &script(
            &report,
            &go,
            &format!("read p < {}; echo \"$p\" > $out", go.display()),
        ),
        "recursive-nix",
    );
    let drv_path = add_drv(&mut c, &sd, &drv).await;
    let out = drv.outputs["out"].path(&sd, "rec", "out").unwrap().unwrap();
    let build = spawn_build(c, drv_path);

    let socket = wait_report(&report).await;
    assert!(socket.ends_with(".nix-socket"), "{}", socket.display());
    let mut r = Client::handshake(&socket, &builder_client_version(), sd.clone()).await;
    assert!(r.version.has_feature(FEATURE_ADD_TO_STORE_SCANNING));
    assert!(r.version.has_feature(FEATURE_DISABLE_SET_OPTIONS));
    assert!(!r.version.has_feature(FEATURE_SUBMIT_OUTPUT));
    assert_eq!(
        r.trusted,
        Some(ekabuild_wire::worker::TrustedFlag::NotTrusted)
    );

    // Outside the closure: invisible.
    assert!(!r.is_valid(&outside).await);
    assert!(matches!(
        r.call(&Request::QueryPathInfo(outside.clone()))
            .await
            .unwrap(),
        Response::PathInfo(None)
    ));
    let e = r
        .call(&Request::BuildPaths(BuildPathsRequest {
            paths: vec![DerivedPath::Opaque(outside.clone())],
            mode: BuildMode::Normal,
        }))
        .await
        .unwrap_err();
    assert!(
        e.msg.contains("in recursive Nix because path is unknown"),
        "{}",
        e.msg
    );

    // Added paths become visible, censored, and count as dependencies.
    let Response::Path(foo) = r
        .call(&Request::AddTextToStore(AddTextToStoreRequest {
            name: "foo".into(),
            text: "foo".into(),
            references: BTreeSet::new(),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(r.is_valid(&foo).await);
    let Response::PathInfo(Some(info)) =
        r.call(&Request::QueryPathInfo(foo.clone())).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(info.registration_time, 0);
    assert!(info.sigs.is_empty() && !info.ultimate);
    let Response::PathSet(all) = r.call(&Request::QueryAllValidPaths).await.unwrap() else {
        panic!()
    };
    assert!(all.contains(&foo) && !all.contains(&outside), "{all:?}");

    // `AddToStoreScanning`: references among what the build may use.
    let contents = format!("{} {}", sd.display(&foo), sd.display(&outside));
    let Response::ValidPathInfo(scanned) = r
        .call_framed(
            &Request::AddToStoreScanning(AddToStoreScanningRequest {
                name: "scanned".into(),
                method: ContentAddressMethod::NixArchive,
                hash_algo: HashAlgo::Sha256,
                dump: DumpFormat::Nar,
            }),
            &file_nar(contents.as_bytes(), false),
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(scanned.info.references, BTreeSet::from([foo.clone()]));
    assert!(r.is_valid(&scanned.path).await);

    // Not served here.
    r.send(&Request::SubmitOutput(SubmitOutputRequest {
        path: SingleDerivedPath::Opaque(foo.clone()),
        output: "out".into(),
    }))
    .await;
    let (_, err) = r.messages().await;
    assert!(err.unwrap().msg.contains("invalid operation"));
    drop(r);

    // The output refers to the added path.
    // Atomically: the builder polls for the file.
    let tmp = d.root().join("go.tmp");
    std::fs::write(&tmp, format!("{}\n", sd.display(&scanned.path))).unwrap();
    std::fs::rename(&tmp, &go).unwrap();
    let res = tokio::time::timeout(Duration::from_secs(60), build)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        matches!(res[0].result.outcome, BuildOutcome::Success(_)),
        "{:?}",
        res[0].result
    );
    let mut c = d.connect().await;
    let content = std::fs::read_to_string(sd.display(&out)).unwrap();
    assert_eq!(content, format!("{}\n", sd.display(&scanned.path)));
    let Response::PathInfo(Some(info)) = c.call(&Request::QueryPathInfo(out)).await.unwrap() else {
        panic!()
    };
    assert_eq!(info.references, BTreeSet::from([scanned.path]));
}

#[tokio::test(flavor = "multi_thread")]
async fn recursive_nix_needs_the_experimental_feature() {
    let d = Daemon::start(
        &["--force-trusted"],
        "sandbox = false\nsystem-features = recursive-nix\n",
    );
    let sd = d.store_dir.clone();
    let mut c = d.connect().await;
    let drv = derivation(
        &sd,
        "rec",
        DerivationOutput::Deferred,
        "echo > $out",
        "recursive-nix",
    );
    let drv_path = add_drv(&mut c, &sd, &drv).await;
    let res = spawn_build(c, drv_path).await.unwrap().unwrap();
    let BuildOutcome::Failure(f) = &res[0].result.outcome else {
        panic!("{:?}", res[0].result)
    };
    assert!(
        f.msg
            .contains("experimental Nix feature 'recursive-nix' is disabled"),
        "{}",
        f.msg
    );
}

fn floating() -> DerivationOutput {
    DerivationOutput::CaFloating {
        method: ContentAddressMethod::NixArchive,
        algo: HashAlgo::Sha256,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn builder_rpc_submits_outputs() {
    let d = Daemon::start(&["--force-trusted"], &format!("sandbox = false\n{XP}"));
    let sd = d.store_dir.clone();
    let mut c = d.connect().await;
    let (report, go) = (d.root().join("report"), d.root().join("go"));
    // `out` is not set for `builder-rpc-v0` builders.
    let drv = derivation(
        &sd,
        "rpc",
        floating(),
        &script(&report, &go, "if [ -n \"${out+set}\" ]; then exit 1; fi"),
        "builder-rpc-v0",
    );
    let drv_path = add_drv(&mut c, &sd, &drv).await;
    let build = spawn_build(c, drv_path.clone());

    let socket = wait_report(&report).await;
    let mut r = Client::handshake(&socket, &builder_client_version(), sd.clone()).await;
    assert_eq!(r.version, WorkerVersion::builder_rpc_v0());

    let (req, nar) = nar_add("rpc", &dir_nar());
    let Response::ValidPathInfo(info) = r.call_framed(&req, &nar).await.unwrap() else {
        panic!()
    };
    assert!(r.is_valid(&info.path).await);
    let submit = |p: &StorePath| {
        Request::SubmitOutput(SubmitOutputRequest {
            path: SingleDerivedPath::Opaque(p.clone()),
            output: "out".into(),
        })
    };
    assert!(matches!(
        r.call(&submit(&info.path)).await.unwrap(),
        Response::Ack
    ));
    let e = r.call(&submit(&info.path)).await.unwrap_err();
    assert!(e.msg.contains("submit duplicate output"), "{}", e.msg);

    // Anything outside the allowlist ends the connection.
    r.send(&Request::QueryPathInfo(info.path.clone())).await;
    let (_, err) = r.messages().await;
    assert!(
        err.unwrap().msg.contains("not allowed inside derivation"),
        "allowlist"
    );
    r.expect_closed().await;

    std::fs::write(&go, "").unwrap();
    let res = tokio::time::timeout(Duration::from_secs(60), build)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let BuildOutcome::Success(s) = &res[0].result.outcome else {
        panic!("{:?}", res[0].result)
    };
    assert_eq!(s.built_outputs["out"].out_path, info.path);

    // The realisation is registered.
    let mut c = d.connect().await;
    let Response::OutputMap(m) = c
        .call(&Request::QueryDerivationOutputMap(drv_path))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(m["out"], Some(info.path));
}

#[tokio::test(flavor = "multi_thread")]
async fn builder_rpc_fails_without_a_submission() {
    let d = Daemon::start(&["--force-trusted"], &format!("sandbox = false\n{XP}"));
    let sd = d.store_dir.clone();
    let mut c = d.connect().await;
    let drv = derivation(&sd, "nosubmit", floating(), "true", "builder-rpc-v0");
    let drv_path = add_drv(&mut c, &sd, &drv).await;
    let res = spawn_build(c, drv_path).await.unwrap().unwrap();
    let BuildOutcome::Failure(f) = &res[0].result.outcome else {
        panic!("{:?}", res[0].result)
    };
    assert!(f.msg.contains("failed to submit output"), "{}", f.msg);
}

/// Concern 84: in the namespace sandbox, a path added through the build's
/// socket is bind-mounted into the running chroot (`addDependency`), so the
/// builder can read it.
#[tokio::test(flavor = "multi_thread")]
async fn sandboxed_recursive_nix_sees_added_paths() {
    let helper = Path::new(env!("CARGO_BIN_EXE_ekabuildd")).with_file_name("ekabuild-sandbox");
    if !sh().starts_with("/nix/store/") || !helper.exists() {
        eprintln!("SKIPPED: sh is not in /nix/store or the helper is not built");
        return;
    }
    if !ekabuild_sandbox::probe::KernelProbe::run(&helper).sandbox_available() {
        eprintln!("SKIPPED: no namespace sandbox");
        return;
    }
    let probe_dir = tempfile::tempdir().unwrap();
    let ctl = probe_dir.path().canonicalize().unwrap();
    let d = Daemon::start(
        &["--force-trusted"],
        &format!(
            "sandbox = true\nsandbox-fallback = false\nsandbox-paths = /nix/store /ctl={}\n{XP}",
            ctl.display()
        ),
    );
    let sd = d.store_dir.clone();
    let mut c = d.connect().await;
    let drv = derivation(
        &sd,
        "rec-sandboxed",
        DerivationOutput::Deferred,
        &script(
            Path::new("/ctl/report"),
            Path::new("/ctl/go"),
            "read p < /ctl/go; { read -r l || true; echo \"$l\"; } < \"$p\" > $out",
        ),
        "recursive-nix",
    );
    let drv_path = add_drv(&mut c, &sd, &drv).await;
    let out = drv.outputs["out"]
        .path(&sd, "rec-sandboxed", "out")
        .unwrap()
        .unwrap();
    let build = spawn_build(c, drv_path);

    let in_sandbox = wait_report(&ctl.join("report")).await;
    assert_eq!(in_sandbox, Path::new("/build/.nix-socket"));
    // The same socket on the host, in the build directory.
    let builds = d.root().join("var/nix/builds");
    let socket = std::fs::read_dir(&builds)
        .unwrap()
        .flatten()
        .map(|e| e.path().join("build/.nix-socket"))
        .find(|p| p.exists())
        .expect("the build's socket");
    let mut r = Client::handshake(&socket, &builder_client_version(), sd.clone()).await;
    let Response::Path(foo) = r
        .call(&Request::AddTextToStore(AddTextToStoreRequest {
            name: "foo".into(),
            text: "added-through-the-socket".into(),
            references: BTreeSet::new(),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    // Atomically: the builder spins on the file's existence, then reads it.
    std::fs::write(ctl.join("go.tmp"), format!("{}\n", sd.display(&foo))).unwrap();
    std::fs::rename(ctl.join("go.tmp"), ctl.join("go")).unwrap();
    drop(r);
    let results = build.await.unwrap().unwrap();
    assert!(
        matches!(results[0].result.outcome, BuildOutcome::Success(_)),
        "{results:?}"
    );
    let got = std::fs::read_to_string(PathBuf::from(sd.display(&out))).unwrap();
    assert_eq!(got, "added-through-the-socket\n");
}
