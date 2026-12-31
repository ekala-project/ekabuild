//! `external-builders` through the daemon socket (Decision 42 (g)), after
//! upstream's `tests/functional/external-builders.sh` (which skips through
//! a daemon): a derivation for a system the setting lists is handed to the
//! program, with its JSON description; others are built as usual; without
//! the experimental feature the build fails with upstream's error.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use common::*;
use ekabuild_core::derivation::{
    Derivation, DerivationError, DerivationInputs, DerivationOutput, ExperimentalFeatures,
    MaskedHashCache, Masker,
};
use ekabuild_core::{
    BuildOutcome, BuildSuccessStatus, DerivedPath, OutputsSpec, StoreDir, StorePath,
};
use ekabuild_wire::daemon::{
    AddTextToStoreRequest, BuildPathsRequest, Request, Response, StderrMessage,
};
use ekabuild_wire::worker::BuildMode;

/// The system upstream's test uses, which no host builds natively.
const SYSTEM: &str = "x68_46-xunil";

/// An absolute `sh` from `PATH`.
fn sh() -> String {
    for dir in std::env::var("PATH").unwrap_or_default().split(':') {
        let p = Path::new(dir).join("sh");
        if p.exists() {
            return p.canonicalize().unwrap().to_string_lossy().into_owned();
        }
    }
    "/bin/sh".to_owned()
}

/// An input-addressed derivation for `system` running `sh -c script`.
fn make(store_dir: &StoreDir, name: &str, system: &str, script: &str) -> Derivation {
    let env: BTreeMap<_, _> = [
        ("builder", sh()),
        ("name", name.to_owned()),
        ("system", system.to_owned()),
        ("out", String::new()),
    ]
    .into_iter()
    .map(|(k, v)| (k.as_bytes().into(), v.as_bytes().into()))
    .collect();
    let mut drv = Derivation {
        name: name.to_owned(),
        outputs: [("out".to_owned(), DerivationOutput::Deferred)].into(),
        inputs: DerivationInputs {
            srcs: BTreeSet::new(),
            drvs: BTreeMap::new(),
        },
        platform: system.as_bytes().into(),
        builder: sh().as_bytes().into(),
        args: vec![b"-c".as_slice().into(), script.as_bytes().into()],
        env,
        structured_attrs: None,
    };
    let read = |p: &StorePath| -> Result<Derivation, DerivationError> {
        Err(DerivationError::Read(p.to_string()))
    };
    let cache = MaskedHashCache::default();
    Masker {
        store_dir,
        read: &read,
        cache: &cache,
        xp: ExperimentalFeatures::default(),
    }
    .fill_in_output_paths(&mut drv)
    .unwrap();
    drv
}

async fn add(c: &mut Client, store_dir: &StoreDir, drv: &Derivation) -> (StorePath, StorePath) {
    let text = String::from_utf8(drv.to_aterm(store_dir).unwrap()).unwrap();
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
    let DerivationOutput::InputAddressed { path } = &drv.outputs["out"] else {
        panic!()
    };
    (p, path.clone())
}

/// `BuildPathsWithResults` of one derivation: its result and build log.
async fn build(c: &mut Client, drv: &StorePath) -> (ekabuild_core::BuildResult, Vec<String>) {
    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: vec![DerivedPath::built(drv.clone(), OutputsSpec::All)],
        mode: BuildMode::Normal,
    });
    c.send(&req).await;
    let (msgs, err) = c.messages().await;
    assert!(err.is_none(), "{err:?}");
    let mut lines = Vec::new();
    for m in msgs {
        if let StderrMessage::Result { fields, .. } = m {
            for f in fields {
                if let ekabuild_wire::daemon::Field::String(s) = f {
                    lines.push(s);
                }
            }
        }
    }
    let Response::KeyedBuildResults(mut r) = Response::read(
        req.op(),
        &c.ctx,
        &mut c.r,
        ekabuild_wire::aio::ReadLimits::default(),
    )
    .await
    .unwrap() else {
        panic!()
    };
    (r.remove(0).result, lines)
}

/// The test's external builder (upstream's, without `jq`: shell builtins
/// only, since it runs with the daemon's environment). It checks its first
/// argument, keeps a copy of the JSON and its working directory, prints a
/// setup line and `"\2\n"`, then writes the output where the JSON's
/// `realStoreDir` says.
fn write_builder(dir: &Path) -> PathBuf {
    let script = dir.join("external-builder.sh");
    let seen = dir.join("seen");
    std::fs::write(
        &script,
        format!(
            r#"#! {sh} -e
[ "$1" = bla ]
[ $# = 2 ]
json=
read -r json < "$2" || true
printf '%s' "$json" > {seen}.json
pwd > {seen}.cwd
printf '%s\n' "${{NIX_BUILD_TOP-unset}}" > {seen}.env
echo "a setup line"
printf '\2\n'
echo xyzzy
rest=${{json#*\"outputs\":\{{\"out\":\"}}
out=${{rest%%\"*}}
rest=${{json#*\"realStoreDir\":\"}}
real=${{rest%%\"*}}
printf foobar > "$real/${{out##*/}}"
"#,
            sh = sh(),
            seen = seen.display(),
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

fn conf(xp: bool, program: &Path) -> String {
    format!(
        "sandbox = false\n{}external-builders = [{{\"systems\": [\"{SYSTEM}\"], \"args\": [\"bla\"], \"program\": \"{}\"}}]\n",
        if xp {
            "experimental-features = external-builders\n"
        } else {
            ""
        },
        program.display()
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_matching_derivation_runs_through_the_external_builder() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let program = write_builder(&dir);
    let d = Daemon::start(&["--force-trusted"], &conf(true, &program));
    let sd = d.store_dir.clone();
    let mut c = d.connect().await;

    let drv = make(&sd, "external", SYSTEM, "echo never run by sh; exit 1");
    let (drv_path, out) = add(&mut c, &sd, &drv).await;
    let (r, lines) = build(&mut c, &drv_path).await;
    let BuildOutcome::Success(s) = &r.outcome else {
        panic!("{r:?} {lines:?}")
    };
    assert_eq!(s.status, BuildSuccessStatus::Built);
    assert_eq!(s.built_outputs["out"].out_path, out);
    assert_eq!(
        std::fs::read_to_string(PathBuf::from(sd.display(&out))).unwrap(),
        "foobar"
    );
    // The program's `"\2"` ended the setup phase: what it printed before
    // is not in the log.
    assert!(lines.contains(&"xyzzy".to_owned()), "{lines:?}");
    assert!(!lines.iter().any(|l| l.contains("setup line")), "{lines:?}");

    // The JSON, as upstream's `startChild` writes it (keys sorted).
    let raw = std::fs::read_to_string(dir.join("seen.json")).unwrap();
    let j: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let keys: Vec<&str> = j.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "args",
            "builder",
            "env",
            "inputPaths",
            "outputs",
            "realStoreDir",
            "storeDir",
            "system",
            "tmpDir",
            "tmpDirInSandbox",
            "topTmpDir",
            "version"
        ]
    );
    assert!(raw.starts_with(r#"{"args":["-c","echo never run by sh; exit 1"],"builder":"#));
    assert_eq!(j["version"], 1);
    assert_eq!(j["builder"], sh());
    assert_eq!(j["system"], SYSTEM);
    assert_eq!(j["storeDir"], sd.as_str());
    assert_eq!(j["realStoreDir"], sd.as_str());
    assert_eq!(j["tmpDirInSandbox"], "/build");
    let top = j["topTmpDir"].as_str().unwrap();
    assert_eq!(j["tmpDir"], format!("{top}/build"));
    assert_eq!(j["inputPaths"], serde_json::json!([]));
    assert_eq!(j["outputs"], serde_json::json!({ "out": sd.display(&out) }));
    assert_eq!(j["env"]["out"], sd.display(&out));
    assert_eq!(j["env"]["NIX_BUILD_TOP"], "/build");
    assert_eq!(j["env"]["TMPDIR"], "/build");
    assert_eq!(j["env"]["HOME"], "/homeless-shelter");
    assert_eq!(j["env"]["system"], SYSTEM);
    // It runs in `tmpDir`, with the daemon's environment, not the
    // builder's.
    assert_eq!(
        std::fs::read_to_string(dir.join("seen.cwd"))
            .unwrap()
            .trim(),
        format!("{top}/build")
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("seen.env"))
            .unwrap()
            .trim(),
        "unset"
    );
    // The build directory is gone afterwards.
    assert!(!Path::new(top).exists());

    // A derivation for the host's system is not handed over.
    std::fs::remove_file(dir.join("seen.json")).unwrap();
    let native = make(
        &sd,
        "native",
        "x86_64-linux",
        "echo built by sh; printf native > $out",
    );
    let (drv_path, out) = add(&mut c, &sd, &native).await;
    let (r, lines) = build(&mut c, &drv_path).await;
    assert!(
        matches!(r.outcome, BuildOutcome::Success(_)),
        "{r:?} {lines:?}"
    );
    assert!(lines.contains(&"built by sh".to_owned()), "{lines:?}");
    assert_eq!(
        std::fs::read_to_string(PathBuf::from(sd.display(&out))).unwrap(),
        "native"
    );
    assert!(!dir.join("seen.json").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_experimental_feature_the_build_fails_as_upstream() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let program = write_builder(&dir);
    let d = Daemon::start(&["--force-trusted"], &conf(false, &program));
    let sd = d.store_dir.clone();
    let mut c = d.connect().await;
    let drv = make(&sd, "external", SYSTEM, "exit 1");
    let (drv_path, _) = add(&mut c, &sd, &drv).await;
    let (r, _) = build(&mut c, &drv_path).await;
    let BuildOutcome::Failure(f) = &r.outcome else {
        panic!("{r:?}")
    };
    // `MissingExperimentalFeature` (`nix:src/libutil/experimental-features.cc`).
    assert!(
        f.msg.contains(
            "experimental Nix feature 'external-builders' is disabled; add \
             '--extra-experimental-features external-builders' to enable it"
        ),
        "{}",
        f.msg
    );
    assert!(!dir.join("seen.json").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_never_finishes_its_setup_fails_the_build() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let program = dir.join("quits.sh");
    std::fs::write(&program, format!("#! {}\necho booting\nexit 4\n", sh())).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let d = Daemon::start(&["--force-trusted"], &conf(true, &program));
    let sd = d.store_dir.clone();
    let mut c = d.connect().await;
    let drv = make(&sd, "external", SYSTEM, "exit 1");
    let (drv_path, _) = add(&mut c, &sd, &drv).await;
    let (r, _) = build(&mut c, &drv_path).await;
    let BuildOutcome::Failure(f) = &r.outcome else {
        panic!("{r:?}")
    };
    assert!(
        f.msg.contains(&format!(
            "while waiting for the build environment for '{}' to initialize (failed with exit \
             code 4, previous messages: booting)",
            sd.display(&drv_path)
        )),
        "{}",
        f.msg
    );
}
