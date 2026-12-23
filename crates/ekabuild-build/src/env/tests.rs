//! Byte-exactness against C++ Nix.
//!
//! `testdata/probes/*` were produced by C++ Nix (2.34, Determinate-based)
//! building probe derivations in a throwaway chroot store
//! (`nix-build --store /tmp/… --keep-failed`, sandboxed). Each builder
//! copied `/proc/$$/environ` and `/proc/$$/cmdline` into its build
//! directory and failed; the kept directory is checked in as is
//! (`environ`, `cmdline`, and `files/` with `.attrs.*`, `passAsFile` and
//! `exportReferencesGraph` files). `path-info.json` is
//! `nix path-info --json -r` of the probes' input closure.
//!
//! `ekabuild-core/testdata/nlohmann-floats.txt` is `<f64 bits> <nlohmann dump>` for
//! doubles printed by nlohmann/json 3.12 compiled with g++: half are
//! doubles whose Grisu2 output differs from the shortest round-trip form.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ekabuild_core::derivation::{
    BasicDerivation, Derivation, ExperimentalFeatures, name_from_path,
};
use ekabuild_core::hash::Hash;
use ekabuild_core::path_info::UnkeyedValidPathInfo;
use ekabuild_core::store_path::{StoreDir, StorePath};
use serde_json::Value;

use super::*;

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/env/testdata")
}

struct FakeStore {
    dir: StoreDir,
    infos: BTreeMap<StorePath, UnkeyedValidPathInfo>,
}

impl EnvStore for FakeStore {
    fn store_dir(&self) -> &StoreDir {
        &self.dir
    }

    fn query_path_info(&self, path: &StorePath) -> Result<UnkeyedValidPathInfo, EnvError> {
        self.infos
            .get(path)
            .cloned()
            .ok_or_else(|| EnvError::Store(format!("path '{path}' is not valid")))
    }

    fn read_derivation(&self, drv_path: &StorePath) -> Result<Derivation, EnvError> {
        Err(EnvError::Store(format!("no derivation {drv_path}")))
    }
}

fn probe_store() -> FakeStore {
    let dir = StoreDir::default();
    let text = std::fs::read_to_string(testdata().join("probes/path-info.json")).unwrap();
    let v: serde_json::Map<String, Value> = serde_json::from_str(&text).unwrap();
    let mut infos = BTreeMap::new();
    for (path, i) in v {
        let mut info = UnkeyedValidPathInfo::new(
            Hash::parse_any_prefixed(i["narHash"].as_str().unwrap()).unwrap(),
        );
        info.nar_size = i["narSize"].as_u64().unwrap();
        info.references = i["references"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| dir.parse_path(r.as_str().unwrap()).unwrap())
            .collect();
        info.ca = i["ca"].as_str().map(|c| c.parse().unwrap());
        infos.insert(dir.parse_path(&path).unwrap(), info);
    }
    FakeStore { dir, infos }
}

fn split_nul(b: &[u8]) -> Vec<Vec<u8>> {
    let b = b.strip_suffix(b"\0").unwrap_or(b);
    b.split(|c| *c == 0).map(<[u8]>::to_vec).collect()
}

fn show(v: &[Vec<u8>]) -> Vec<String> {
    v.iter()
        .map(|x| String::from_utf8_lossy(x).into_owned())
        .collect()
}

/// Everything the C++ builder saw, recomputed from the `.drv`.
fn run_probe(name: &str) {
    let store = probe_store();
    let dir = &store.dir;
    let root = testdata().join("probes").join(name);
    let drv_path = dir
        .parse_path(
            std::fs::read_to_string(root.join("drv-path"))
                .unwrap()
                .trim(),
        )
        .unwrap();
    let xp = ExperimentalFeatures::ALL;
    let drv = Derivation::parse_aterm(
        dir,
        &std::fs::read(root.join("drv")).unwrap(),
        name_from_path(&drv_path).unwrap(),
        xp,
    )
    .unwrap();
    assert!(drv.inputs.drvs.is_empty(), "probes have no input drvs");
    let initial: BTreeMap<String, Option<KnownOutput>> = drv
        .outputs_and_opt_paths(dir)
        .unwrap()
        .into_iter()
        .map(|(n, (_, p))| {
            (
                n,
                p.map(|path| KnownOutput {
                    path,
                    status: PathStatus::Absent,
                }),
            )
        })
        .collect();
    let drv: BasicDerivation = drv.map_inputs(|i| i.srcs);
    let (options, _warnings) = drv.options(dir, xp).unwrap();
    let mut input_paths = BTreeSet::new();
    compute_fs_closure(&store, drv.inputs.iter().cloned(), &mut input_paths).unwrap();

    let layout = BuildDirLayout::sandboxed("/tmp/nix-1".into(), "/build".into());
    layout.check(dir).unwrap();
    let scratch = ScratchOutputs::new(
        dir,
        &drv_path,
        &drv.name,
        &initial,
        layout.needs_hash_rewrite(),
        false,
    )
    .unwrap();
    let desugared = DesugaredEnv::create(&store, &drv, &options, &input_paths).unwrap();
    let host_env = |k: &str| match k {
        "WP2_PROBE_A" => Some("hello".to_owned()),
        "WP2_PROBE_EMPTY" => Some(String::new()),
        _ => None,
    };
    let params = EnvParams {
        store_dir: dir,
        layout: &layout,
        drv_type: drv.drv_type().unwrap(),
        build_cores: 24,
        impure_env_vars: &options.impure_env_vars,
        impure_env: &BTreeMap::new(),
        configurable_impure_env: false,
        host_env: &host_env,
        recursive_nix: false,
    };
    let env = BuilderEnv::new(
        &drv.builder,
        &drv.args,
        &desugared,
        &scratch.input_rewrites,
        &params,
    )
    .unwrap();

    let environ = split_nul(&std::fs::read(root.join("environ")).unwrap());
    assert_eq!(show(&env.envp), show(&environ), "{name}: environ");
    assert_eq!(env.envp, environ, "{name}: environ bytes");
    let cmdline = split_nul(&std::fs::read(root.join("cmdline")).unwrap());
    assert_eq!(show(&env.argv), show(&cmdline), "{name}: cmdline");

    let mut want = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir(root.join("files")) {
        for e in rd {
            let e = e.unwrap();
            want.insert(
                e.file_name().into_string().unwrap(),
                std::fs::read(e.path()).unwrap(),
            );
        }
    }
    assert_eq!(
        env.extra_files.keys().collect::<Vec<_>>(),
        want.keys().collect::<Vec<_>>(),
        "{name}: file names"
    );
    for (f, contents) in &want {
        assert_eq!(
            String::from_utf8_lossy(&env.extra_files[f]),
            String::from_utf8_lossy(contents),
            "{name}: {f}"
        );
        assert_eq!(&env.extra_files[f], contents, "{name}: {f} bytes");
    }
}

/// Structured attrs: floats (Grisu2 and correctly rounded parsing),
/// escapes, `writeShell` number quirks, `exportReferencesGraph`,
/// placeholders in `.attrs.*`.
#[test]
fn probe_structured() {
    run_probe("structured");
}

/// `passAsFile` (with a clobbered `<name>Path` and a missing name),
/// `exportReferencesGraph` files, placeholders in env, args and files.
#[test]
fn probe_plain() {
    run_probe("plain");
}

/// Fixed-output: `NIX_OUTPUT_CHECKED`, `impureEnvVars` (set, empty,
/// unset).
#[test]
fn probe_fod() {
    run_probe("fod");
}

/// Floating CA: placeholders become `makeFallbackPath(outputName)`.
#[test]
fn probe_ca() {
    run_probe("ca");
}

#[test]
fn probe_ca_structured() {
    run_probe("ca-structured");
}

/// nlohmann's Grisu2 for doubles, including ones where it is not the
/// shortest form, and correctly rounded parsing of its output.
#[test]
fn nlohmann_float_vectors() {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../ekabuild-core/testdata/nlohmann-floats.txt"),
    )
    .unwrap();
    let mut n = 0;
    for line in text.lines() {
        let (bits, want) = line.split_once(' ').unwrap();
        let x = f64::from_bits(u64::from_str_radix(bits, 16).unwrap());
        assert_eq!(json::to_chars(x), want, "{bits}");
        let parsed: Value = serde_json::from_str(want).unwrap();
        assert_eq!(
            parsed.as_f64().unwrap().to_bits(),
            x.to_bits(),
            "parse {want} (serde_json needs `float_roundtrip`)"
        );
        n += 1;
    }
    assert!(n >= 3000);
}

/// Unsandboxed: the builder sees the host build dir; a present output
/// is built at a fallback path and its hash rewritten.
#[test]
fn unsandboxed_layout_and_redirect() {
    let dir = StoreDir::default();
    let drv_path = dir
        .parse_path("/nix/store/zxlkppyns8lig12q2v94dlxbdpcl2js1-plain.drv")
        .unwrap();
    let out = dir
        .parse_path("/nix/store/8b34bfyrmg4hjip1janpiciaawxznp4l-plain")
        .unwrap();
    let lib = dir
        .parse_path("/nix/store/9m03d616k15b936bvccc2i10sv701j06-plain-lib")
        .unwrap();
    let layout = BuildDirLayout::unsandboxed("/tmp/nix-build-plain.drv-0".into());
    assert!(layout.needs_hash_rewrite());
    assert_eq!(layout.tmp_dir, layout.tmp_dir_in_sandbox);
    let initial = BTreeMap::from([
        (
            "out".to_owned(),
            Some(KnownOutput {
                path: out.clone(),
                status: PathStatus::Valid,
            }),
        ),
        (
            "lib".to_owned(),
            Some(KnownOutput {
                path: lib.clone(),
                status: PathStatus::Absent,
            }),
        ),
    ]);
    let s = ScratchOutputs::new(&dir, &drv_path, "plain", &initial, true, false).unwrap();
    let fallback = make_fallback_path(&dir, &drv_path, &out).unwrap();
    assert_eq!(fallback.name(), "plain");
    assert_eq!(s.scratch["out"], fallback);
    assert_eq!(s.scratch["lib"], lib);
    assert_eq!(
        s.redirected,
        BTreeMap::from([(out.clone(), fallback.clone())])
    );
    assert_eq!(
        s.input_rewrites[out.hash_part()],
        fallback.hash_part(),
        "final hash → scratch hash"
    );
    assert_eq!(
        s.input_rewrites[&ekabuild_core::derivation::hash_placeholder("out")],
        dir.display(&fallback)
    );
    // Corrupt and not repairing: deleted and rebuilt in place.
    let mut corrupt = initial.clone();
    corrupt.insert(
        "out".into(),
        Some(KnownOutput {
            path: out.clone(),
            status: PathStatus::Corrupt,
        }),
    );
    let s2 = ScratchOutputs::new(&dir, &drv_path, "plain", &corrupt, true, false).unwrap();
    assert_eq!(s2.scratch["out"], out);
    // ... but redirected when repairing.
    let s3 = ScratchOutputs::new(&dir, &drv_path, "plain", &corrupt, true, true).unwrap();
    assert_eq!(s3.scratch["out"], fallback);
    // Sandboxed: always in place.
    let s4 = ScratchOutputs::new(&dir, &drv_path, "plain", &initial, false, true).unwrap();
    assert_eq!(s4.scratch["out"], out);
    assert!(s4.redirected.is_empty());

    let mut desugared = DesugaredEnv::default();
    desugared.variables.insert(
        "fooPath".into(),
        EnvEntry {
            prepend_build_directory: true,
            value: ".attr-x".into(),
        },
    );
    desugared.variables.insert(
        "out".into(),
        EnvEntry {
            prepend_build_directory: false,
            value: dir.display(&out).into(),
        },
    );
    let host_env = |_: &str| None;
    let p = EnvParams {
        store_dir: &dir,
        layout: &layout,
        drv_type: ekabuild_core::derivation::DerivationType::InputAddressed { deferred: false },
        build_cores: 3,
        impure_env_vars: &BTreeSet::from(["http_proxy".to_owned()]),
        impure_env: &BTreeMap::new(),
        configurable_impure_env: false,
        host_env: &host_env,
        recursive_nix: true,
    };
    let env = BuilderEnv::new(&"/bin/sh".into(), &[], &desugared, &s.input_rewrites, &p).unwrap();
    let top = "/tmp/nix-build-plain.drv-0";
    let want: Vec<String> = [
        "HOME=/homeless-shelter".to_owned(),
        "NIX_BUILD_CORES=3".to_owned(),
        format!("NIX_BUILD_TOP={top}"),
        "NIX_LOG_FD=2".to_owned(),
        format!("NIX_REMOTE=unix://{top}/.nix-socket"),
        "NIX_STORE=/nix/store".to_owned(),
        "PATH=/path-not-set".to_owned(),
        format!("PWD={top}"),
        format!("TEMP={top}"),
        format!("TEMPDIR={top}"),
        "TERM=xterm-256color".to_owned(),
        format!("TMP={top}"),
        format!("TMPDIR={top}"),
        format!("fooPath={top}/.attr-x"),
        format!("out={}", dir.display(&fallback)),
    ]
    .into();
    assert_eq!(show(&env.envp), want);
    assert_eq!(env.argv, vec![b"sh".to_vec()]);
}

#[test]
fn sandbox_build_dir_must_not_contain_store() {
    let dir = StoreDir::default();
    let bad = BuildDirLayout::sandboxed("/tmp/x".into(), "/nix".into());
    assert!(bad.check(&dir).is_err());
    let ok = BuildDirLayout::sandboxed("/tmp/x".into(), "/build".into());
    assert!(ok.check(&dir).is_ok());
}

#[test]
fn impure_env_setting_needs_feature() {
    let dir = StoreDir::default();
    let layout = BuildDirLayout::sandboxed("/tmp/x".into(), "/build".into());
    let host_env = |_: &str| Some("host".to_owned());
    let vars = BTreeSet::from(["A".to_owned(), "B".to_owned()]);
    let setting = BTreeMap::from([("A".to_owned(), "set".to_owned())]);
    let fod = ekabuild_core::derivation::DerivationType::ContentAddressed {
        sandboxed: false,
        fixed: true,
    };
    let mut p = EnvParams {
        store_dir: &dir,
        layout: &layout,
        drv_type: fod,
        build_cores: 1,
        impure_env_vars: &vars,
        impure_env: &setting,
        configurable_impure_env: false,
        host_env: &host_env,
        recursive_nix: false,
    };
    let err = init_env(&DesugaredEnv::default(), &p).unwrap_err();
    assert_eq!(
        err.to_string(),
        "experimental Nix feature 'configurable-impure-env' is disabled; add '--extra-experimental-features configurable-impure-env' to enable it"
    );
    p.configurable_impure_env = true;
    let env = init_env(&DesugaredEnv::default(), &p).unwrap();
    assert_eq!(env[b"A".as_slice()], "set");
    assert_eq!(env[b"B".as_slice()], "host");
    assert_eq!(env[b"NIX_OUTPUT_CHECKED".as_slice()], "1");
    // Sandboxed derivations never see them.
    p.drv_type = ekabuild_core::derivation::DerivationType::InputAddressed { deferred: false };
    let env = init_env(&DesugaredEnv::default(), &p).unwrap();
    assert!(!env.contains_key(b"A".as_slice()));
}

#[test]
fn export_references_rejects_outside_inputs() {
    let store = probe_store();
    let cu = store
        .dir
        .parse_path("/nix/store/8rl3icp3pgbbg6kmc145g7hb9cd78cp0-coreutils-9.12")
        .unwrap();
    let err = export_references(&store, &BTreeSet::from([cu]), &BTreeSet::new()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "cannot export references of path '/nix/store/8rl3icp3pgbbg6kmc145g7hb9cd78cp0-coreutils-9.12' because it is not in the input closure of the derivation"
    );
}

/// Real structured-attrs derivations from `/nix/store` (read-only): the
/// evaluator wrote `__json` with nlohmann's `dump()`, so parsing and
/// dumping must give the same bytes; also renders `.attrs.json` and
/// `.attrs.sh` for each. `EKABUILD_REAL_DRV_SAMPLE` caps the number of
/// `.drv` files read (default 20000; 0 = all).
#[test]
#[ignore = "reads /nix/store; run explicitly"]
fn real_store_structured_attrs() {
    let dir = StoreDir::default();
    let mut all: Vec<StorePath> = std::fs::read_dir(dir.as_str())
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".drv"))
        .filter_map(|n| StorePath::from_base_name(&n).ok())
        .collect();
    all.sort();
    let want: usize = std::env::var("EKABUILD_REAL_DRV_SAMPLE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20000);
    let step = all.len().checked_div(want).unwrap_or(1).max(1);
    let (mut structured, mut floats) = (0, 0);
    let mut failures = Vec::new();
    for p in all.iter().step_by(step) {
        let Ok(bytes) = std::fs::read(Path::new(dir.as_str()).join(p.base_name())) else {
            continue;
        };
        if !bytes.windows(8).any(|w| w == b"\"__json\"") {
            continue;
        }
        let Ok(drv) = Derivation::parse_aterm(
            &dir,
            &bytes,
            name_from_path(p).unwrap(),
            ExperimentalFeatures::ALL,
        ) else {
            continue;
        };
        let Some(sa) = &drv.structured_attrs else {
            continue;
        };
        structured += 1;
        let verbatim = sa.verbatim.as_deref().unwrap();
        if json::dump_object(&sa.attrs) != verbatim {
            failures.push(p.to_string());
        }
        floats += count_floats(&Value::Object(sa.attrs.clone()));
        let mut attrs = sa.attrs.clone();
        attrs.insert("outputs".into(), Value::Null);
        let _ = write_shell(&attrs);
    }
    eprintln!(
        "{structured} structured-attrs drvs ({floats} floats), {} mismatches",
        failures.len()
    );
    assert!(failures.is_empty(), "{failures:?}");
}

fn count_floats(v: &Value) -> usize {
    match v {
        Value::Number(n) if n.is_f64() => 1,
        Value::Array(a) => a.iter().map(count_floats).sum(),
        Value::Object(o) => o.values().map(count_floats).sum(),
        _ => 0,
    }
}
