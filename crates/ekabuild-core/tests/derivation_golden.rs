//! Upstream golden data for the derivation model:
//! `$EKABUILD_NIX_SRC/src/libstore-tests/data/derivation/**` and the
//! `downstream-placeholder` vectors in
//! `$EKABUILD_NIX_SRC/src/libstore-tests/downstream-placeholder.cc`.
//!
//! The expectations mirror `nix:src/libstore-tests/derivation/*.cc`. The
//! data files are LGPL and are read at test time, never copied.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::derivation::{
    self, BasicDerivation, Derivation, DerivationError, DerivationOutput, DownstreamPlaceholder,
    ExperimentalFeatures, MaskedHash, MaskedHashCache, Masker, aterm, json, options, resolution,
};
use ekabuild_core::derived_path::SingleDerivedPath;
use ekabuild_core::hash::HashAlgo;
use ekabuild_core::{StoreDir, StorePath};
use serde_json::Value;

fn nix_src() -> PathBuf {
    let root = std::env::var_os("EKABUILD_NIX_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nix"));
    assert!(
        root.join("src/libstore-tests/data").is_dir(),
        "upstream Nix source not found at {}. Set EKABUILD_NIX_SRC to a checkout of Nix \
         2.37.0 (2984107c); golden tests must not pass silently without it.",
        root.display()
    );
    root
}

fn data(rel: &str) -> PathBuf {
    nix_src()
        .join("src/libstore-tests/data/derivation")
        .join(rel)
}

fn read(rel: &str) -> Vec<u8> {
    std::fs::read(data(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn read_json(rel: &str) -> Value {
    serde_json::from_slice(&read(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn store() -> StoreDir {
    StoreDir::default()
}

const NO_XP: ExperimentalFeatures = ExperimentalFeatures {
    ca_derivations: false,
    dynamic_derivations: false,
    impure_derivations: false,
    git_hashing: false,
};
const CA: ExperimentalFeatures = ExperimentalFeatures {
    ca_derivations: true,
    dynamic_derivations: false,
    impure_derivations: false,
    git_hashing: false,
};
const DYN: ExperimentalFeatures = ExperimentalFeatures {
    ca_derivations: false,
    dynamic_derivations: true,
    impure_derivations: false,
    git_hashing: false,
};

/// ATerm → value → ATerm is byte-identical; value → JSON is the golden
/// JSON; golden JSON → value is the ATerm value.
fn aterm_json_case(
    dir: &StoreDir,
    stem: &str,
    name: &str,
    xp: ExperimentalFeatures,
    windows: bool,
) -> Derivation {
    let bytes = read(&format!("{stem}.drv"));
    let drv =
        aterm::parse(dir, &bytes, name, xp, windows).unwrap_or_else(|e| panic!("{stem}: {e}"));
    assert_eq!(
        String::from_utf8_lossy(&aterm::unparse(&drv, dir, windows).unwrap()),
        String::from_utf8_lossy(&bytes),
        "{stem}: ATerm round trip"
    );
    let golden = read_json(&format!("{stem}.json"));
    assert_eq!(json::to_json(&drv).unwrap(), golden, "{stem}: to_json");
    let from: Derivation = json::from_json(&golden, xp).unwrap();
    assert_eq!(from, drv, "{stem}: from_json");
    // A JSON-built derivation has no verbatim `__json`, so this also
    // checks the canonical dump against upstream's encoding.
    assert_eq!(
        aterm::unparse(&from, dir, windows).unwrap(),
        bytes,
        "{stem}: JSON → ATerm"
    );
    drv
}

#[test]
fn simple_and_dynamic_derivations() {
    let drv = aterm_json_case(
        &store(),
        "simple-derivation",
        "simple-derivation",
        NO_XP,
        false,
    );
    assert_eq!(drv.inputs.drvs.len(), 1);
    let drv = aterm_json_case(
        &store(),
        "dyn-dep-derivation",
        "dyn-dep-derivation",
        DYN,
        false,
    );
    assert!(drv.has_dynamic_drv_dep());
    // Without the feature, the versioned form is refused.
    assert!(matches!(
        Derivation::parse_aterm(
            &store(),
            &read("dyn-dep-derivation.drv"),
            "dyn-dep-derivation",
            NO_XP
        ),
        Err(DerivationError::MissingFeature {
            feature: "dynamic-derivations",
            ..
        })
    ));
}

#[test]
fn windows_store_dir() {
    let dir = StoreDir::new(r"C:\ProgramData\nix\store");
    let drv = aterm_json_case(&dir, "windows-store-dir", "windows-store-dir", NO_XP, true);
    // Unescaped, the `\n` of `\nix` reads back as a newline: refused.
    let plain = aterm::unparse(&drv, &dir, false).unwrap();
    assert!(aterm::parse(&dir, &plain, &drv.name, NO_XP, false).is_err());
    // Escaped paths are refused when the store dir does not need them.
    let escaped = aterm::unparse(&drv, &dir, true).unwrap();
    assert!(aterm::parse(&dir, &escaped, &drv.name, NO_XP, false).is_err());
}

#[test]
fn aterm_encoding_every_byte() {
    let bytes = read("aterm-encoding.drv");
    let drv = Derivation::parse_aterm(&store(), &bytes, "foo", NO_XP).unwrap();
    assert_eq!(drv.to_aterm(&store()).unwrap(), bytes);
    assert_eq!(drv.builder.len(), 256);
    masker(
        &store(),
        &|_: &StorePath| unreachable!(),
        &MaskedHashCache::default(),
        NO_XP,
    )
    .check_invariants(&drv)
    .unwrap();
}

#[test]
fn bad_aterm_files() {
    for (stem, name) in [
        ("bad-ca-fixed-path", "fixed"),
        ("bad-input-drv-not-derivation", "simple-derivation"),
        ("bad-old-version-dyn-deps", "dyn-dep-derivation"),
    ] {
        let r = Derivation::parse_aterm(
            &store(),
            &read(&format!("{stem}.drv")),
            name,
            ExperimentalFeatures::ALL,
        );
        assert!(
            matches!(r, Err(DerivationError::Format(_))),
            "{stem}: {r:?}"
        );
    }
}

/// `MalformedATermTest` in `nix:src/libstore-tests/derivation/external-formats.cc`.
#[test]
fn malformed_aterm_messages() {
    let cases: &[(&[u8], &str)] = &[
        (b"", "expected 'D' character"),
        (b"D", "does not start with"),
        (b"Derive(", "expected '[' character"),
        (b"Derive([", "expected '(' character"),
        (b"Derive([(\"out\",\"", "unterminated"),
        (b"Derive([(\"out\",\"\xff", "unterminated"),
        (b"DrvWithVersion(\"invalid-version\",", "unknown derivation ATerm format version 'invalid-version'"),
        (b"Derive([(\"out\\n\")", "unexpected escape sequence in unquoted string"),
        (
            b"Derive([(\"blahblah\x7f\x00\",\"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-foo\",\"\",\"\")]",
            "expected ',' character",
        ),
        (b"Derive([(\"out\",\"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-foo)", "unterminated string in derivation"),
        (
            b"Derive([(\"out\",\"/nix/store/\\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-foo\")",
            "unexpected escape sequence in unquoted string",
        ),
        (
            b"Derive([(\"out\",\"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-foo\",\"sha256\\0\"))",
            "unknown escape '\\0'",
        ),
        (
            b"Derive([(\"bar\",\"/gnu/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-foo\",\"\",\"\")",
            "path '/gnu/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-foo' is not in the Nix store",
        ),
        (
            b"Derive([(\"bar\",\"/nix/store/foo/../aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-foo\",\"\",\"\")",
            "store path basename 'foo/../aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-foo' contains illegal base-32 character 'o'",
        ),
        (b"Derive([(\"out\",\"\",\"\",\"abc\")],", "hash specified without hash algorithm"),
        (
            b"Derive([(\"out\",\"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-foo\",\"\",\"abc\")],",
            "hash specified without hash algorithm",
        ),
        (b"Derive([(\"b\",\"\",\"\",\"\"),(\"a\",\"\",\"\",\"\")]", "output name 'a' does not appear in a sorted order"),
        (b"Derive([(\"a\",\"\",\"\",\"\"),(\"a\",\"\",\"\",\"\")]", "duplicate output name 'a'"),
    ];
    for (input, msg) in cases {
        let err = Derivation::parse_aterm(&store(), input, "foo", NO_XP).unwrap_err();
        assert!(
            err.to_string().contains(msg),
            "{}: got {err:?}, want {msg:?}",
            String::from_utf8_lossy(input)
        );
    }
}

#[test]
fn output_json() {
    for (stem, xp) in [
        ("inputAddressed", NO_XP),
        ("caFixedFlat", NO_XP),
        ("caFixedNAR", NO_XP),
        ("caFixedText", DYN),
        ("caFloating", CA),
        ("deferred", NO_XP),
        ("impure", ExperimentalFeatures::ALL),
    ] {
        let golden = read_json(&format!("output-{stem}.json"));
        let o = json::output_from_json(&golden, xp).unwrap();
        assert_eq!(json::output_to_json(&o), golden, "{stem}");
    }
    let o = json::output_from_json(&read_json("output-caFloating.json"), NO_XP);
    assert!(matches!(o, Err(DerivationError::MissingFeature { .. })));
}

fn masker<'a>(
    dir: &'a StoreDir,
    read: &'a dyn derivation::ReadDerivation,
    cache: &'a MaskedHashCache,
    xp: ExperimentalFeatures,
) -> Masker<'a> {
    Masker {
        store_dir: dir,
        read,
        cache,
        xp,
    }
}

const ADVANCED: [&str; 4] = [
    "advanced-attributes-defaults",
    "advanced-attributes",
    "advanced-attributes-structured-attrs-defaults",
    "advanced-attributes-structured-attrs",
];

#[test]
fn advanced_attributes() {
    for (dir, xp) in [("ia", NO_XP), ("ca", CA)] {
        for stem in ADVANCED {
            let drv = aterm_json_case(&store(), &format!("{dir}/{stem}"), stem, xp, false);
            assert_eq!(drv.structured_attrs.is_some(), stem.contains("structured"));
            let (sd, cache) = (store(), MaskedHashCache::default());
            let none = |_: &StorePath| -> Result<Derivation, _> {
                Err(DerivationError::Read("no store".into()))
            };
            let m = masker(&sd, &none, &cache, xp);
            // IA drvs here name inputs that are not available, so only the
            // CA (floating) ones can be checked without a store.
            if dir == "ca" {
                m.check_invariants(&drv).unwrap();
            }
        }
    }
}

/// `TEST_JSON_OPTIONS` and `testDerivationOptions` in
/// `nix:src/libstore-tests/derivation/advanced-attrs.cc`.
#[test]
fn derivation_options() {
    let cases = [
        (
            "ia",
            NO_XP,
            "advanced-attributes-defaults",
            Some("defaults"),
            &[][..],
        ),
        (
            "ia",
            NO_XP,
            "advanced-attributes",
            Some("all_set"),
            &["rainbow", "uid-range"][..],
        ),
        (
            "ia",
            NO_XP,
            "advanced-attributes-structured-attrs-defaults",
            Some("structuredAttrs_defaults"),
            &[][..],
        ),
        (
            "ia",
            NO_XP,
            "advanced-attributes-structured-attrs",
            Some("structuredAttrs_all_set"),
            &["rainbow", "uid-range"][..],
        ),
        (
            "ca",
            CA,
            "advanced-attributes-defaults",
            None,
            &["ca-derivations"][..],
        ),
        (
            "ca",
            CA,
            "advanced-attributes",
            Some("all_set"),
            &["ca-derivations", "rainbow", "uid-range"][..],
        ),
        (
            "ca",
            CA,
            "advanced-attributes-structured-attrs-defaults",
            None,
            &["ca-derivations"][..],
        ),
        (
            "ca",
            CA,
            "advanced-attributes-structured-attrs",
            Some("structuredAttrs_all_set"),
            &["ca-derivations", "rainbow", "uid-range"][..],
        ),
    ];
    for (dir, xp, stem, golden, features) in cases {
        let drv = Derivation::parse_aterm(&store(), &read(&format!("{dir}/{stem}.drv")), "foo", xp)
            .unwrap();
        let (opts, _warnings) = options::options_from_env(
            &store(),
            &drv.inputs.to_set(),
            &drv.env,
            drv.structured_attrs.as_ref(),
            xp,
        )
        .unwrap();
        let want: BTreeSet<String> = features.iter().map(|s| s.to_string()).collect();
        let ty = drv.drv_type().unwrap();
        assert_eq!(opts.get_required_system_features(ty), want, "{dir}/{stem}");
        assert_eq!(opts.use_uid_range(ty), want.contains("uid-range"));
        assert_eq!(
            opts.substitutes_allowed(false),
            !stem.ends_with("attributes") && !stem.ends_with("attrs")
        );
        if let Some(g) = golden {
            let golden = read_json(&format!("{dir}/derivation-options/{g}.json"));
            assert_eq!(json::options_to_json(&opts), golden, "{dir}/{stem}");
            let back = json::options_from_json::<SingleDerivedPath>(&golden).unwrap();
            assert_eq!(back, opts, "{dir}/{stem}: options from_json");
            if dir == "ia" {
                // The `StorePath` form encodes identically.
                let sp = json::options_from_json::<StorePath>(&golden).unwrap();
                assert_eq!(json::options_to_json(&sp), golden);
            }
        }
    }
}

/// The `masked/` fixtures (`nix:src/libstore-tests/derivation/masked.cc`).
#[test]
fn masked_hashes() {
    let dir = store();
    let parse = |stem: &str, name: &str| {
        let bytes = read(&format!("masked/{stem}.drv"));
        let drv = Derivation::parse_aterm(&dir, &bytes, name, NO_XP).unwrap();
        assert_eq!(drv.to_aterm(&dir).unwrap(), bytes, "{stem}");
        let golden = read_json(&format!("masked/{stem}.json"));
        assert_eq!(json::to_json(&drv).unwrap(), golden, "{stem}: to_json");
        drv
    };
    let mut written: BTreeMap<StorePath, Derivation> = BTreeMap::new();
    let mut named = BTreeMap::new();
    for (stem, name) in [
        ("source-first", "source"),
        ("source-second", "source"),
        ("intermediate-first", "intermediate"),
        ("intermediate-second", "intermediate"),
        ("parent-split", "parent"),
        ("parent-joined", "parent"),
    ] {
        let drv = parse(stem, name);
        written.insert(drv.store_path(&dir).unwrap(), drv.clone());
        named.insert(stem, drv);
    }
    let read_drv = |p: &StorePath| {
        written
            .get(p)
            .cloned()
            .ok_or_else(|| DerivationError::Read(format!("no {p}")))
    };
    let cache = MaskedHashCache::default();
    let m = masker(&dir, &read_drv, &cache, NO_XP);

    // The two sources differ but hash the same, as do the intermediates.
    let h = |s: &str| m.hash_input(&named[s]).unwrap();
    assert!(matches!(h("source-first"), MaskedHash::CaOutputHashes(_)));
    assert_eq!(h("source-first"), h("source-second"));
    assert!(matches!(h("intermediate-first"), MaskedHash::DrvHash(_)));
    assert_eq!(h("intermediate-first"), h("intermediate-second"));
    assert_eq!(h("parent-split"), MaskedHash::Deferred);

    for stem in [
        "intermediate-first",
        "intermediate-second",
        "parent-split",
        "parent-joined",
    ] {
        let fm = m.fully_mask(&named[stem]).unwrap().unwrap();
        assert_eq!(
            String::from_utf8(aterm::unparse(&fm, &dir, false).unwrap()).unwrap(),
            String::from_utf8(read(&format!("masked/{stem}-fully-masked.drv"))).unwrap(),
            "{stem}"
        );
        assert_eq!(
            json::to_json(&fm).unwrap(),
            read_json(&format!("masked/{stem}-fully-masked.json")),
            "{stem}"
        );
        let back: derivation::MaskedDerivation = json::from_json(
            &read_json(&format!("masked/{stem}-fully-masked.json")),
            NO_XP,
        )
        .unwrap();
        assert_eq!(back, fm);
    }
    assert_eq!(
        m.own_masked_hash(&named["parent-split"]).unwrap(),
        m.own_masked_hash(&named["parent-joined"]).unwrap()
    );
    for stem in ["intermediate-first", "intermediate-second"] {
        let im = m.input_mask(&named[stem]).unwrap().unwrap();
        assert_eq!(
            aterm::unparse(&im, &dir, false).unwrap(),
            read(&format!("masked/{stem}-input-masked.drv")),
            "{stem}"
        );
        assert_eq!(
            json::to_json(&im).unwrap(),
            read_json(&format!("masked/{stem}-input-masked.json"))
        );
        // The intermediates' output paths are their input addresses. They
        // were filled in from a derivation without output env vars, so
        // (as upstream) only the masked hash without them reproduces them:
        // `fillInOutputPaths` then `checkInvariants` fails for such a drv.
        let mut bare = named[stem].clone();
        bare.env.clear();
        let h = m.own_masked_hash(&bare).unwrap().unwrap();
        for (name, o) in &named[stem].outputs {
            let DerivationOutput::InputAddressed { path } = o else {
                panic!("{stem}")
            };
            assert_eq!(
                *path,
                derivation::make_output_path(&dir, name, &h, "intermediate").unwrap()
            );
        }
        assert!(m.check_invariants(&named[stem]).is_err());
    }
    for stem in ["source-first", "source-second"] {
        assert!(m.check_invariants(&named[stem]).unwrap().is_empty());
    }
    // A deferred parent gets its outputs filled in.
    let mut parent = named["parent-split"].clone();
    m.fill_in_output_paths(&mut parent).unwrap();
    assert!(matches!(
        parent.outputs["out"],
        DerivationOutput::InputAddressed { .. }
    ));
}

/// `nix:src/libstore-tests/derivation/invariants.cc`.
#[test]
fn invariants() {
    let dir = store();
    let cache = MaskedHashCache::default();
    let dep = Derivation {
        name: "dependency".into(),
        outputs: BTreeMap::from([(
            "out".into(),
            DerivationOutput::CaFloating {
                method: ContentAddressMethod::NixArchive,
                algo: HashAlgo::Sha256,
            },
        )]),
        inputs: Default::default(),
        platform: "x86_64-linux".into(),
        builder: "/bin/sh".into(),
        args: vec![],
        env: BTreeMap::from([("out".into(), "".into())]),
        structured_attrs: None,
    };
    let dep_path = dep.store_path(&dir).unwrap();
    let read_drv = |p: &StorePath| {
        if *p == dep_path {
            Ok(dep.clone())
        } else {
            Err(DerivationError::Read(format!("no {p}")))
        }
    };
    let m = masker(&dir, &read_drv, &cache, NO_XP);
    let load = |stem: &str| -> Derivation {
        json::from_json(&read_json(&format!("invariants/{stem}.json")), NO_XP).unwrap()
    };

    for stem in [
        "filled-in-deferred-empty-env-var",
        "filled-in-deferred-no-env-var",
    ] {
        let mut drv = load(&format!("{stem}-pre"));
        m.fill_in_output_paths(&mut drv).unwrap();
        assert_eq!(
            json::to_json(&drv).unwrap(),
            read_json(&format!("invariants/{stem}-post.json")),
            "{stem}"
        );
        // Only a derivation whose output env var existed (empty) before
        // filling in passes `checkInvariants` afterwards (upstream quirk:
        // masking blanks present vars but does not add absent ones).
        assert_eq!(m.check_invariants(&drv).is_ok(), stem.contains("empty"));
    }
    let mut drv = load("filled-in-idempotent");
    let before = drv.clone();
    m.fill_in_output_paths(&mut drv).unwrap();
    assert_eq!(drv, before);

    let mut drv = load("bad-path");
    assert!(m.fill_in_output_paths(&mut drv).is_err());

    // A wrong env var for a formerly deferred output only warns, and is
    // corrected.
    let mut drv = load("bad-env-var");
    let warnings = m.fill_in_output_paths(&mut drv).unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(m.check_invariants(&drv).unwrap().is_empty());

    // Depending on a floating CA derivation stays deferred; the fixture's
    // input is the derivation built above, so this also checks its path.
    let mut drv = load("depends-on-drv-pre");
    assert_eq!(drv.inputs.drvs.keys().next(), Some(&dep_path));
    let before = drv.clone();
    m.fill_in_output_paths(&mut drv).unwrap();
    assert_eq!(drv, before);
    let mut drv = load("bad-depends-on-drv-pre");
    let err = m.fill_in_output_paths(&mut drv).unwrap_err();
    assert!(err.to_string().contains("should be deferred"), "{err}");
}

#[test]
fn invariants_constructed() {
    let dir = store();
    let cache = MaskedHashCache::default();
    let none =
        |p: &StorePath| -> Result<Derivation, _> { Err(DerivationError::Read(format!("no {p}"))) };
    let m = masker(&dir, &none, &cache, NO_XP);
    let base = |outputs: Vec<(&str, DerivationOutput)>, env: Vec<(&str, &str)>| Derivation {
        name: "t".into(),
        outputs: outputs.into_iter().map(|(n, o)| (n.into(), o)).collect(),
        inputs: Default::default(),
        platform: "x86_64-linux".into(),
        builder: "/bin/sh".into(),
        args: vec![],
        env: env.into_iter().map(|(k, v)| (k.into(), v.into())).collect(),
        structured_attrs: None,
    };
    let floating = DerivationOutput::CaFloating {
        method: ContentAddressMethod::NixArchive,
        algo: HashAlgo::Sha256,
    };
    // Mixed output types are an error, not a panic.
    let mut mixed = base(
        vec![("dev", floating), ("out", DerivationOutput::Deferred)],
        vec![("out", ""), ("dev", "")],
    );
    assert!(m.fill_in_output_paths(&mut mixed).is_err());
    assert!(m.check_invariants(&mixed).is_err());
    // builder-rpc-v0: no output env vars, and not for input addressing.
    let fixed = DerivationOutput::CaFixed {
        ca: ekabuild_core::ContentAddress {
            method: ContentAddressMethod::NixArchive,
            hash: ekabuild_core::Hash::compute(HashAlgo::Sha256, b"foo"),
        },
    };
    let mut rpc = base(
        vec![("out", fixed)],
        vec![("requiredSystemFeatures", "builder-rpc-v0")],
    );
    let before = rpc.clone();
    m.fill_in_output_paths(&mut rpc).unwrap();
    assert_eq!(rpc, before);
    m.check_invariants(&rpc).unwrap();
    let mut rpc_ia = base(
        vec![("out", DerivationOutput::Deferred)],
        vec![("requiredSystemFeatures", "builder-rpc-v0"), ("out", "")],
    );
    assert!(m.fill_in_output_paths(&mut rpc_ia).is_err());
}

/// `nix:src/libstore-tests/derivation/resolution.cc`.
#[test]
fn try_resolve() {
    let dir = store();
    let trace = |stem: &str| -> BTreeMap<SingleDerivedPath, StorePath> {
        serde_json::from_value::<Vec<(Value, Value)>>(read_json(&format!(
            "try-resolve/{stem}-buildTrace.json"
        )))
        .unwrap()
        .into_iter()
        .map(|(k, v)| {
            (
                json::single_derived_path_from_json(&k).unwrap(),
                StorePath::from_base_name(v.as_str().unwrap()).unwrap(),
            )
        })
        .collect()
    };
    let resolve = |stem: &str| {
        let before: Derivation =
            json::from_json(&read_json(&format!("try-resolve/{stem}-before.json")), CA).unwrap();
        let t = trace(stem);
        let r = resolution::try_resolve(&before, &dir, CA, |drv, out| {
            t.get(&SingleDerivedPath::Built {
                drv_path: Box::new(drv.clone()),
                output: out.to_owned(),
            })
            .cloned()
        })
        .unwrap();
        (before, r.map(|(d, _)| d))
    };
    for (stem, after) in [
        ("no-inputs", "after"),
        ("with-inputs", "after"),
        ("export-ref-subpath", "resolved"),
        ("export-ref-subpath-sa", "resolved"),
    ] {
        let (before, resolved) = resolve(stem);
        assert!(resolution::should_resolve(&before, CA).unwrap() || before.inputs.drvs.is_empty());
        let resolved = resolved.unwrap_or_else(|| panic!("{stem}: unresolved"));
        let golden = read_json(&format!("try-resolve/{stem}-{after}.json"));
        assert_eq!(json::to_json(&resolved).unwrap(), golden, "{stem}");
        let from: BasicDerivation = json::from_json(&golden, CA).unwrap();
        assert_eq!(from.inputs, resolved.inputs);
        assert_eq!(
            json::to_json(&resolution::unresolve(&resolved)).unwrap()["inputs"]["srcs"],
            golden["inputs"]
        );

        if stem.starts_with("export-ref") {
            let (opts, _) = options::options_from_env(
                &dir,
                &before.inputs.to_set(),
                &before.env,
                before.structured_attrs.as_ref(),
                CA,
            )
            .unwrap();
            assert_eq!(
                json::options_to_json(&opts),
                read_json(&format!("try-resolve/{stem}-before-options.json")),
                "{stem}"
            );
            let (ropts, _) = options::options_from_env_basic(
                &dir,
                &resolved.env,
                resolved.structured_attrs.as_ref(),
                CA,
            )
            .unwrap();
            assert_eq!(
                json::options_to_json(&ropts),
                read_json(&format!("try-resolve/{stem}-resolved-options.json")),
                "{stem}"
            );
            // Resolving the options directly gives the same.
            let t = trace(stem);
            let direct = options::try_resolve(&opts, |drv, out| {
                t.get(&SingleDerivedPath::Built {
                    drv_path: Box::new(drv.clone()),
                    output: out.to_owned(),
                })
                .cloned()
            })
            .unwrap();
            assert_eq!(
                direct.export_references_graph,
                ropts.export_references_graph
            );
        }
    }
    let (_, r) = resolve("resolution-failure");
    assert!(r.is_none());
}

/// The vectors in `nix:src/libstore-tests/downstream-placeholder.cc`,
/// extracted from the source at test time.
#[test]
fn downstream_placeholders() {
    let src =
        std::fs::read_to_string(nix_src().join("src/libstore-tests/downstream-placeholder.cc"))
            .unwrap();
    let quoted =
        |s: &str| -> Vec<String> { s.split('"').skip(1).step_by(2).map(str::to_owned).collect() };
    let test = |name: &str| -> Vec<String> {
        let start = src
            .find(&format!("TEST(DownstreamPlaceholder, {name})"))
            .unwrap();
        let body = &src[start..];
        let end = body[1..].find("TEST(").map_or(body.len(), |i| i + 1);
        quoted(&body[..end])
    };
    // unknownCaOutput: [xp, drvPath, output, expected].
    let q = test("unknownCaOutput");
    let (drv, out, want) = (&q[q.len() - 3], &q[q.len() - 2], &q[q.len() - 1]);
    let p =
        DownstreamPlaceholder::unknown_ca_output(&StorePath::from_base_name(drv).unwrap(), out, CA)
            .unwrap();
    assert_eq!(p.render(), *want);
    assert!(
        DownstreamPlaceholder::unknown_ca_output(
            &StorePath::from_base_name(drv).unwrap(),
            out,
            NO_XP
        )
        .is_err()
    );
    // unknownDerivation: [xp, drvPath, output, output, expected].
    let q = test("unknownDerivation");
    let n = q.len();
    let xp = ExperimentalFeatures::ALL;
    let inner = DownstreamPlaceholder::unknown_ca_output(
        &StorePath::from_base_name(&q[n - 4]).unwrap(),
        &q[n - 3],
        xp,
    )
    .unwrap();
    let p = DownstreamPlaceholder::unknown_derivation(&inner, &q[n - 2], xp).unwrap();
    assert_eq!(p.render(), q[n - 1]);
    // And through a `SingleDerivedPath`.
    let built = SingleDerivedPath::Built {
        drv_path: Box::new(SingleDerivedPath::Opaque(
            StorePath::from_base_name(&q[n - 4]).unwrap(),
        )),
        output: q[n - 3].clone(),
    };
    assert_eq!(
        DownstreamPlaceholder::from_built(&built, &q[n - 2], xp)
            .unwrap()
            .render(),
        q[n - 1]
    );
}

#[test]
fn hash_placeholder_in_env() {
    // A floating CA output's env var is its hash placeholder.
    let drv = Derivation::parse_aterm(
        &store(),
        &read("ca/advanced-attributes.drv"),
        "advanced-attributes",
        CA,
    )
    .unwrap();
    assert_eq!(
        drv.env_var("out").unwrap(),
        derivation::hash_placeholder("out").as_str()
    );
}
