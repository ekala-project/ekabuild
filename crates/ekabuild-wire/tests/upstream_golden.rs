//! Upstream golden vectors: every `.bin` under
//! `$EKABUILD_NIX_SRC/src/libstore-tests/data/{common,worker,serve}-protocol`
//! must decode to the value the upstream C++ test defines, and that value
//! must encode back to the exact bytes.
//!
//! Values mirror `nix:src/libstore-tests/{common,worker,serve}-protocol.cc`.
//! The data files are LGPL and are read at test time, never copied.

// Test helpers outside `#[test]` fns unwrap too; placeholder names mirror upstream.
#![allow(clippy::unwrap_used, clippy::disallowed_names)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::path::PathBuf;
use std::sync::Mutex;

use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::hash::HashAlgo;
use ekabuild_core::{
    BuildFailure, BuildFailureStatus, BuildOutcome, BuildResult, BuildSuccess, BuildSuccessStatus,
    BuildTimings, ContentAddress, DerivedPath, DrvOutput, Hash, KeyedBuildResult, OutputsSpec,
    Realisation, Signature, StoreDir, StorePath, UnkeyedRealisation, UnkeyedValidPathInfo,
    ValidPathInfo,
};
use ekabuild_wire::legacy::{LegacyDrvOutput, LegacyRealisation};
use ekabuild_wire::serve::{self, BuildOptions};
use ekabuild_wire::version::FEATURE_REALISATION_WITH_PATH;
use ekabuild_wire::worker::{self, BuildMode, ClientHandshakeInfo, TrustedFlag};
use ekabuild_wire::{VersionNumber, WireContext, WireDecode, WireEncode, WorkerVersion};

const COMMON: &str = "common-protocol";
const WORKER: &str = "worker-protocol";
const SERVE: &str = "serve-protocol";

/// Every vector a test below checks. The coverage gate fails if a `.bin`
/// in the data directories is missing here, or listed here but absent.
const CLAIMED: &[(&str, &[&str])] = &[
    (
        COMMON,
        &[
            "content-address.bin",
            "drv-output.bin",
            "optional-content-address.bin",
            "optional-store-path.bin",
            "realisation.bin",
            "realisation-with-deps.bin",
            "set.bin",
            "store-path.bin",
            "string.bin",
            "vector.bin",
        ],
    ),
    (
        WORKER,
        &[
            "build-mode.bin",
            "build-result-1.27.bin",
            "build-result-1.28.bin",
            "build-result-1.29.bin",
            "build-result-1.29-compat.bin",
            "build-result-1.37.bin",
            "build-result-realisation-with-path-not-hash.bin",
            "client-handshake-info_1_30.bin",
            "client-handshake-info_1_33.bin",
            "client-handshake-info_1_35.bin",
            "content-address.bin",
            "derived-path-1.29.bin",
            "derived-path-1.30.bin",
            "drv-output.bin",
            "drv-output-realisation-with-path-not-hash.bin",
            "handshake-to-client.bin",
            "keyed-build-result-1.29.bin",
            "optional-content-address.bin",
            "optional-store-path.bin",
            "optional-trusted-flag.bin",
            "realisation.bin",
            "realisation-realisation-with-path-not-hash.bin",
            "realisation-with-deps.bin",
            "set.bin",
            "store-path.bin",
            "string.bin",
            "unkeyed-realisation-realisation-with-path-not-hash.bin",
            "unkeyed-valid-path-info-1.15.bin",
            "valid-path-info-1.15.bin",
            "valid-path-info-1.16.bin",
            "vector.bin",
        ],
    ),
    (
        SERVE,
        &[
            "build-options-2.1.bin",
            "build-options-2.2.bin",
            "build-options-2.3.bin",
            "build-options-2.7.bin",
            "build-result-2.2.bin",
            "build-result-2.3.bin",
            "build-result-2.6.bin",
            "build-result-2.7-compat.bin",
            "build-result-2.8.bin",
            "content-address.bin",
            "drv-output-2.8.bin",
            "drv-output.bin",
            "handshake-to-client.bin",
            "optional-content-address.bin",
            "optional-store-path.bin",
            "realisation-2.8.bin",
            "realisation.bin",
            "realisation-with-deps.bin",
            "set.bin",
            "store-path.bin",
            "string.bin",
            "unkeyed-realisation-2.8.bin",
            "unkeyed-valid-path-info-2.3.bin",
            "unkeyed-valid-path-info-2.4.bin",
            "vector.bin",
        ],
    ),
];

/// Vectors that are claimed but can't be matched, with the reason. Empty:
/// every vector passes.
const KNOWN_GAPS: &[(&str, &str, &str)] = &[];

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn nix_src() -> PathBuf {
    let root = std::env::var_os("EKABUILD_NIX_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nix"));
    let data = root.join("src/libstore-tests/data");
    assert!(
        data.is_dir(),
        "upstream Nix source not found: {} does not exist. Set EKABUILD_NIX_SRC to a \
         checkout of Nix 2.37.0 (2984107c); golden tests must not pass silently without it.",
        data.display()
    );
    data
}

/// Every vector read by a check in this process, for the coverage gate.
static CHECKED: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());

fn read_vector(dir: &str, stem: &str) -> Vec<u8> {
    let file = format!("{stem}.bin");
    let claimed = CLAIMED
        .iter()
        .any(|(d, files)| *d == dir && files.contains(&file.as_str()));
    assert!(claimed, "{dir}/{file} is tested but not in CLAIMED");
    CHECKED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert((dir.to_owned(), file.clone()));
    let path = nix_src().join(dir).join(&file);
    std::fs::read(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()))
}

/// `VERSIONED_CHARACTERIZATION_TEST`: decode and encode must both match.
fn check<T>(ctx: &WireContext, dir: &str, stem: &str, expected: T)
where
    T: WireEncode + WireDecode + PartialEq + Debug,
{
    let bytes = read_vector(dir, stem);
    let got: T = ctx
        .decode_exact(&bytes)
        .unwrap_or_else(|e| panic!("{dir}/{stem}: decode failed: {e}"));
    assert_eq!(got, expected, "{dir}/{stem}: decoded value differs");
    let encoded = ctx
        .encode_to_vec(&expected)
        .unwrap_or_else(|e| panic!("{dir}/{stem}: encode failed: {e}"));
    assert_eq!(encoded, bytes, "{dir}/{stem}: encoding differs");
}

/// `VERSIONED_READ_CHARACTERIZATION_TEST`: decode only (the encoding is
/// lossy). The value must still survive our own round trip.
fn check_read<T>(ctx: &WireContext, dir: &str, stem: &str, expected: T)
where
    T: WireEncode + WireDecode + PartialEq + Debug,
{
    let bytes = read_vector(dir, stem);
    let got: T = ctx
        .decode_exact(&bytes)
        .unwrap_or_else(|e| panic!("{dir}/{stem}: decode failed: {e}"));
    assert_eq!(got, expected, "{dir}/{stem}: decoded value differs");
    let again: T = ctx
        .decode_exact(&ctx.encode_to_vec(&expected).unwrap())
        .unwrap();
    assert_eq!(again, expected, "{dir}/{stem}: own round trip differs");
}

fn sp(s: &str) -> StorePath {
    StorePath::from_base_name(s).unwrap()
}

fn worker_ctx(minor: u8) -> WireContext {
    WireContext::worker(WorkerVersion::new(1, minor))
}

fn worker_feature_ctx() -> WireContext {
    WireContext::worker(WorkerVersion::new(1, 38).with_features([FEATURE_REALISATION_WITH_PATH]))
}

/// `WorkerProtoTest::defaultVersion`: 1.10.
fn worker_default() -> WireContext {
    worker_ctx(10)
}

fn serve_ctx(minor: u8) -> WireContext {
    WireContext::serve(VersionNumber::new(2, minor))
}

/// `ServeProtoTest::defaultVersion`: 2.5.
fn serve_default() -> WireContext {
    serve_ctx(5)
}

fn sri(s: &str) -> Hash {
    Hash::parse_any_prefixed(s).unwrap()
}

fn nar_hash() -> Hash {
    sri("sha256-FePFYIlMuycIXPZbWi7LGEiMmZSX9FMbaQenWBzm1Sc=")
}

fn sig(name: &str) -> Signature {
    Signature {
        key_name: name.into(),
        sig: vec![0; 64],
    }
}

fn sigs(names: &[&str]) -> BTreeSet<Signature> {
    names.iter().map(|n| sig(n)).collect()
}

fn strings(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

fn string_set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

// ---------------------------------------------------------------------------
// Values shared by several protocols
// ---------------------------------------------------------------------------

type Strings5 = (String, String, String, String, String);

fn string_value() -> Strings5 {
    (
        "".into(),
        "hi".into(),
        "white rabbit".into(),
        "大白兔".into(),
        // Upstream writes `"oh no \0\0\0 what was that!"`, but building a
        // `std::string` from a C string literal stops at the first NUL.
        "oh no ".into(),
    )
}

fn store_path_value() -> (StorePath, StorePath) {
    (
        sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo"),
        sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo-bar"),
    )
}

fn content_address_value() -> (ContentAddress, ContentAddress, ContentAddress) {
    (
        ContentAddress {
            method: ContentAddressMethod::Text,
            hash: Hash::compute(HashAlgo::Sha256, b"Derive(...)"),
        },
        ContentAddress {
            method: ContentAddressMethod::Flat,
            hash: Hash::compute(HashAlgo::Sha1, b"blob blob..."),
        },
        ContentAddress {
            method: ContentAddressMethod::NixArchive,
            hash: Hash::compute(HashAlgo::Sha256, b"(...)"),
        },
    )
}

type VectorValue = (Vec<String>, Vec<String>, Vec<String>, Vec<Vec<String>>);

fn vector_value() -> VectorValue {
    (
        vec![],
        strings(&[""]),
        strings(&["", "foo", "bar"]),
        vec![vec![], strings(&[""]), strings(&["", "1", "2"])],
    )
}

type SetValue = (
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<BTreeSet<String>>,
);

fn set_value() -> SetValue {
    (
        string_set(&[]),
        string_set(&[""]),
        string_set(&["", "foo", "bar"]),
        [
            string_set(&[]),
            string_set(&[""]),
            string_set(&["", "1", "2"]),
        ]
        .into_iter()
        .collect(),
    )
}

fn optional_store_path_value() -> (Option<StorePath>, Option<StorePath>) {
    (None, Some(sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo-bar")))
}

fn optional_content_address_value() -> (Option<ContentAddress>, Option<ContentAddress>) {
    (
        None,
        Some(ContentAddress {
            method: ContentAddressMethod::Flat,
            hash: Hash::compute(HashAlgo::Sha1, b"blob blob..."),
        }),
    )
}

/// Checks the protocol-independent vectors present in every directory.
fn check_common_values(ctx: &WireContext, dir: &str) {
    check(ctx, dir, "string", string_value());
    check(ctx, dir, "store-path", store_path_value());
    check(ctx, dir, "content-address", content_address_value());
    check(ctx, dir, "vector", vector_value());
    check(ctx, dir, "set", set_value());
    check(ctx, dir, "optional-store-path", optional_store_path_value());
    check(
        ctx,
        dir,
        "optional-content-address",
        optional_content_address_value(),
    );
}

/// Pre-2.37 hash-modulo vectors; values from the common-protocol tests
/// removed in upstream commit `faca7db63`. Identical bytes in all three
/// directories.
fn check_legacy_values(ctx: &WireContext, dir: &str) {
    let baz = LegacyDrvOutput {
        drv_hash: nar_hash(),
        output_name: "baz".into(),
    };
    check(
        ctx,
        dir,
        "drv-output",
        (
            baz.clone(),
            LegacyDrvOutput {
                drv_hash: sri("sha256-b4afnqKCO9oWXgYHb9DeQ2berSwOjS27rSd9TxXDc/U="),
                output_name: "quux".into(),
            },
        ),
    );
    let foo = sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo");
    let signed = LegacyRealisation {
        id: baz.clone(),
        out_path: foo.clone(),
        signatures: sigs(&["asdf", "qwer"]),
    };
    check(
        ctx,
        dir,
        "realisation",
        (
            LegacyRealisation {
                id: baz,
                out_path: foo,
                signatures: BTreeSet::new(),
            },
            signed.clone(),
        ),
    );
    // `READ_CHARACTERIZATION_TEST`: the dependent realisations are dropped.
    check_read(ctx, dir, "realisation-with-deps", (signed,));
}

fn drv_output_value() -> (DrvOutput, DrvOutput) {
    let drv = sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo.drv");
    (
        DrvOutput {
            drv_path: drv.clone(),
            output_name: "baz".into(),
        },
        DrvOutput {
            drv_path: drv,
            output_name: "quux".into(),
        },
    )
}

fn unkeyed_realisation_value() -> UnkeyedRealisation {
    UnkeyedRealisation {
        out_path: sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo"),
        signatures: sigs(&["asdf", "qwer"]),
    }
}

fn realisation_value() -> Realisation {
    Realisation {
        id: drv_output_value().0,
        value: unkeyed_realisation_value(),
    }
}

fn failure(status: BuildFailureStatus, non_det: bool, timings: BuildTimings) -> BuildResult {
    BuildResult {
        outcome: BuildOutcome::Failure(BuildFailure {
            status,
            msg: "no idea why".into(),
            is_non_deterministic: non_det,
        }),
        timings,
    }
}

fn built(outputs: bool, timings: BuildTimings) -> BuildResult {
    let mut built_outputs = BTreeMap::new();
    if outputs {
        for name in ["foo", "bar"] {
            built_outputs.insert(
                name.to_owned(),
                UnkeyedRealisation::new(sp(&format!("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-{name}"))),
            );
        }
    }
    BuildResult {
        outcome: BuildOutcome::Success(BuildSuccess {
            status: BuildSuccessStatus::Built,
            built_outputs,
        }),
        timings,
    }
}

fn timings(times_built: u32, cpu: bool) -> BuildTimings {
    BuildTimings {
        times_built,
        start_time: 30,
        stop_time: 50,
        cpu_user: cpu.then_some(500_000_000),
        cpu_system: cpu.then_some(604_000_000),
    }
}

type BuildResults = (BuildResult, BuildResult, BuildResult);

/// The three results without timings or outputs (worker 1.27, serve 2.2).
fn build_results_plain() -> BuildResults {
    (
        failure(
            BuildFailureStatus::OutputRejected,
            false,
            Default::default(),
        ),
        failure(
            BuildFailureStatus::NotDeterministic,
            false,
            Default::default(),
        ),
        built(false, Default::default()),
    )
}

/// The three results with timings and two outputs; `cpu` adds CPU times
/// to the success.
fn build_results_full(cpu: bool) -> BuildResults {
    (
        failure(
            BuildFailureStatus::OutputRejected,
            false,
            Default::default(),
        ),
        failure(
            BuildFailureStatus::NotDeterministic,
            true,
            timings(3, false),
        ),
        built(true, timings(1, cpu)),
    )
}

// ---------------------------------------------------------------------------
// Common protocol (`nix:src/libstore-tests/common-protocol.cc`)
// ---------------------------------------------------------------------------

#[test]
fn common_protocol() {
    let ctx = WireContext::common();
    check_common_values(&ctx, COMMON);
    check_legacy_values(&ctx, COMMON);
}

// ---------------------------------------------------------------------------
// Worker protocol (`nix:src/libstore-tests/worker-protocol.cc`)
// ---------------------------------------------------------------------------

#[test]
fn worker_common_values() {
    check_common_values(&worker_default(), WORKER);
    check_legacy_values(&worker_default(), WORKER);
}

#[test]
fn worker_derived_path() {
    let foo = sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo");
    let bar_drv = sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar.drv");
    check(
        &worker_ctx(29),
        WORKER,
        "derived-path-1.29",
        (
            DerivedPath::Opaque(foo.clone()),
            DerivedPath::built(bar_drv.clone(), OutputsSpec::All),
            DerivedPath::built(bar_drv.clone(), OutputsSpec::names(["x", "y"])),
        ),
    );
    check(
        &worker_ctx(30),
        WORKER,
        "derived-path-1.30",
        (
            DerivedPath::Opaque(foo),
            DerivedPath::Opaque(sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo.drv")),
            DerivedPath::built(bar_drv.clone(), OutputsSpec::All),
            DerivedPath::built(bar_drv, OutputsSpec::names(["x", "y"])),
        ),
    );
}

#[test]
fn worker_realisations() {
    let ctx = worker_feature_ctx();
    check(
        &ctx,
        WORKER,
        "drv-output-realisation-with-path-not-hash",
        drv_output_value(),
    );
    check(
        &ctx,
        WORKER,
        "unkeyed-realisation-realisation-with-path-not-hash",
        unkeyed_realisation_value(),
    );
    check(
        &ctx,
        WORKER,
        "realisation-realisation-with-path-not-hash",
        realisation_value(),
    );
    // Without the feature, upstream refuses to encode these.
    assert!(worker_ctx(38).encode_to_vec(&drv_output_value().0).is_err());
}

#[test]
fn worker_build_result() {
    check(
        &worker_ctx(27),
        WORKER,
        "build-result-1.27",
        build_results_plain(),
    );
    check_read(&worker_ctx(28), WORKER, "build-result-1.28", {
        let (a, b, _) = build_results_plain();
        (a, b, built(true, Default::default()))
    });
    check_read(
        &worker_ctx(29),
        WORKER,
        "build-result-1.29",
        build_results_full(false),
    );
    check(
        &worker_ctx(29),
        WORKER,
        "build-result-1.29-compat",
        build_results_full(false),
    );
    check_read(
        &worker_ctx(37),
        WORKER,
        "build-result-1.37",
        build_results_full(true),
    );
    check(
        &worker_feature_ctx(),
        WORKER,
        "build-result-realisation-with-path-not-hash",
        build_results_full(true),
    );
}

#[test]
fn worker_keyed_build_result() {
    let (a, b, _) = build_results_full(false);
    check(
        &worker_ctx(29),
        WORKER,
        "keyed-build-result-1.29",
        (
            KeyedBuildResult {
                path: DerivedPath::Opaque(sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-xxx")),
                result: a,
            },
            KeyedBuildResult {
                path: DerivedPath::built(
                    sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar.drv"),
                    OutputsSpec::names(["out"]),
                ),
                result: b,
            },
        ),
    );
}

fn base_info() -> UnkeyedValidPathInfo {
    let mut info = UnkeyedValidPathInfo::new(nar_hash());
    info.registration_time = 23423;
    info.nar_size = 34878;
    info
}

#[test]
fn worker_path_info() {
    let bar = sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar");
    let bar_drv = sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar.drv");

    let mut with_refs = base_info();
    with_refs.deriver = Some(bar_drv.clone());
    with_refs.references = [sp("g1w7hyyyy1w7hy3qg1w7hy3qgqqqqy3q-foo.drv")].into();
    check(
        &worker_ctx(15),
        WORKER,
        "unkeyed-valid-path-info-1.15",
        (base_info(), with_refs),
    );

    let keyed = |info| ValidPathInfo {
        path: bar.clone(),
        info,
    };
    let mut with_self_ref = base_info();
    with_self_ref.deriver = Some(bar_drv);
    with_self_ref.references = [sp("g1w7hyyyy1w7hy3qg1w7hy3qgqqqqy3q-foo"), bar.clone()].into();
    check(
        &worker_ctx(15),
        WORKER,
        "valid-path-info-1.15",
        (keyed(base_info()), keyed(with_self_ref.clone())),
    );

    let mut ultimate = base_info();
    ultimate.ultimate = true;
    let mut signed = with_self_ref;
    signed.sigs = sigs(&["fake-sig-1", "fake-sig-2"]);
    let mut from_ca = ValidPathInfo::make_from_ca(
        &StoreDir::default(),
        "foo",
        ContentAddressMethod::NixArchive,
        Hash::compute(HashAlgo::Sha256, b"(...)"),
        [bar.clone()].into(),
        true,
        nar_hash(),
    )
    .unwrap();
    from_ca.info.registration_time = 23423;
    from_ca.info.nar_size = 34878;
    check(
        &worker_ctx(16),
        WORKER,
        "valid-path-info-1.16",
        (keyed(ultimate), keyed(signed), from_ca),
    );
}

#[test]
fn worker_small_types() {
    check(
        &worker_default(),
        WORKER,
        "build-mode",
        (BuildMode::Normal, BuildMode::Repair, BuildMode::Check),
    );
    check(
        &worker_default(),
        WORKER,
        "optional-trusted-flag",
        (
            None::<TrustedFlag>,
            Some(TrustedFlag::Trusted),
            Some(TrustedFlag::NotTrusted),
        ),
    );
}

#[test]
fn worker_client_handshake_info() {
    check(
        &worker_ctx(30),
        WORKER,
        "client-handshake-info_1_30",
        (ClientHandshakeInfo::default(),),
    );
    let version = |v: &str| ClientHandshakeInfo {
        daemon_nix_version: Some(v.into()),
        remote_trusts_us: None,
    };
    check(
        &worker_ctx(33),
        WORKER,
        "client-handshake-info_1_33",
        (version("foo"), version("bar")),
    );
    check(
        &worker_ctx(35),
        WORKER,
        "client-handshake-info_1_35",
        (
            ClientHandshakeInfo {
                remote_trusts_us: Some(TrustedFlag::NotTrusted),
                ..version("foo")
            },
            ClientHandshakeInfo {
                remote_trusts_us: Some(TrustedFlag::Trusted),
                ..version("bar")
            },
        ),
    );
}

/// `handshake_log` / `handshake_client_replay`: the daemon's half of a
/// handshake at 1.10 on both sides.
#[test]
fn worker_handshake() {
    let to_client = read_vector(WORKER, "handshake-to-client");
    let local = WorkerVersion::new(1, 10);

    // Replay as the client.
    let mut to_daemon = Vec::new();
    let got = worker::client_handshake(&mut to_client.as_slice(), &mut to_daemon, &local).unwrap();
    assert_eq!(got, local);

    // The daemon, fed the client's bytes, must produce the vector.
    let mut out = Vec::new();
    let got = worker::server_handshake(&mut to_daemon.as_slice(), &mut out, &local).unwrap();
    assert_eq!(got, local);
    assert_eq!(out, to_client);

    // `handshake_client_truncated_replay_throws`.
    for len in 0..to_client.len() {
        assert!(worker::client_handshake(&mut &to_client[..len], &mut Vec::new(), &local).is_err());
    }
    // `handshake_client_corrupted_throws`.
    for idx in 0..to_client.len() {
        let mut bad = to_client.clone();
        bad[idx] = bad[idx].wrapping_mul(4).wrapping_add(1);
        let res = worker::client_handshake(&mut bad.as_slice(), &mut Vec::new(), &local);
        if idx < 4 || idx == 9 || (4..8).contains(&idx) || idx >= 12 {
            assert!(res.is_err(), "corrupting byte {idx} must fail");
        } else {
            assert_eq!(res.unwrap(), local, "byte {idx}");
        }
    }
}

// ---------------------------------------------------------------------------
// Serve protocol (`nix:src/libstore-tests/serve-protocol.cc`)
// ---------------------------------------------------------------------------

#[test]
fn serve_common_values() {
    check_common_values(&serve_default(), SERVE);
    check_legacy_values(&serve_default(), SERVE);
}

#[test]
fn serve_realisations() {
    let ctx = serve_ctx(8);
    check(&ctx, SERVE, "drv-output-2.8", drv_output_value());
    check(
        &ctx,
        SERVE,
        "unkeyed-realisation-2.8",
        unkeyed_realisation_value(),
    );
    check(&ctx, SERVE, "realisation-2.8", realisation_value());
    assert!(serve_ctx(7).encode_to_vec(&realisation_value()).is_err());
}

#[test]
fn serve_build_result() {
    check(
        &serve_ctx(2),
        SERVE,
        "build-result-2.2",
        build_results_plain(),
    );
    check(&serve_ctx(3), SERVE, "build-result-2.3", {
        let (a, b, _) = build_results_full(false);
        let t = BuildTimings {
            times_built: 0,
            ..timings(0, false)
        };
        (a, b, built(false, t))
    });
    check_read(
        &serve_ctx(6),
        SERVE,
        "build-result-2.6",
        build_results_full(false),
    );
    check(
        &serve_ctx(7),
        SERVE,
        "build-result-2.7-compat",
        build_results_full(false),
    );
    check(
        &serve_ctx(8),
        SERVE,
        "build-result-2.8",
        build_results_full(false),
    );
}

#[test]
fn serve_path_info() {
    let bar_drv = sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar.drv");
    let refs: BTreeSet<_> = [sp("g1w7hyyyy1w7hy3qg1w7hy3qgqqqqy3q-foo.drv")].into();

    let mut a = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
    a.nar_size = 34878;
    let mut b = a.clone();
    b.deriver = Some(bar_drv.clone());
    b.references = refs.clone();
    check(&serve_ctx(3), SERVE, "unkeyed-valid-path-info-2.3", (a, b));

    let mut c = UnkeyedValidPathInfo::new(nar_hash());
    c.deriver = Some(bar_drv.clone());
    c.references = refs;
    c.nar_size = 34878;
    let mut d = ValidPathInfo::make_from_ca(
        &StoreDir::default(),
        "foo",
        ContentAddressMethod::NixArchive,
        Hash::compute(HashAlgo::Sha256, b"(...)"),
        [sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar")].into(),
        true,
        nar_hash(),
    )
    .unwrap()
    .info;
    d.deriver = Some(bar_drv);
    d.nar_size = 34878;
    d.sigs = sigs(&["fake-sig-1", "fake-sig-2"]);
    check(&serve_ctx(4), SERVE, "unkeyed-valid-path-info-2.4", (c, d));
}

#[test]
fn serve_build_options() {
    check(
        &serve_ctx(1),
        SERVE,
        "build-options-2.1",
        BuildOptions {
            max_silent_time: 5,
            build_timeout: 6,
            ..Default::default()
        },
    );
    check(
        &serve_ctx(2),
        SERVE,
        "build-options-2.2",
        BuildOptions {
            max_silent_time: 5,
            build_timeout: 6,
            max_log_size: 7,
            ..Default::default()
        },
    );
    check(
        &serve_ctx(3),
        SERVE,
        "build-options-2.3",
        BuildOptions {
            max_silent_time: 5,
            build_timeout: 6,
            max_log_size: 7,
            nr_repeats: 8,
            enforce_determinism: true,
            ..Default::default()
        },
    );
    check(
        &serve_ctx(7),
        SERVE,
        "build-options-2.7",
        BuildOptions {
            max_silent_time: 5,
            build_timeout: 6,
            max_log_size: 7,
            nr_repeats: 8,
            enforce_determinism: false,
            keep_failed: true,
        },
    );
}

#[test]
fn serve_handshake() {
    let to_client = read_vector(SERVE, "handshake-to-client");
    let local = VersionNumber::new(2, 5);

    let mut to_server = Vec::new();
    let got = serve::client_handshake(&mut to_client.as_slice(), &mut to_server, local).unwrap();
    assert_eq!(got, local);

    let mut out = Vec::new();
    let got = serve::server_handshake(&mut to_server.as_slice(), &mut out, local).unwrap();
    assert_eq!(got, local);
    assert_eq!(out, to_client);

    for len in 0..to_client.len() {
        assert!(serve::client_handshake(&mut &to_client[..len], &mut Vec::new(), local).is_err());
    }
    for idx in 0..to_client.len() {
        let mut bad = to_client.clone();
        bad[idx] = bad[idx].wrapping_mul(4).wrapping_add(1);
        let res = serve::client_handshake(&mut bad.as_slice(), &mut Vec::new(), local);
        if idx < 4 || idx == 9 || (4..8).contains(&idx) || idx >= 12 {
            assert!(res.is_err(), "corrupting byte {idx} must fail");
        } else {
            // `min` with our version saves us (upstream comment).
            assert_eq!(res.unwrap(), local, "byte {idx}");
        }
    }
}

// ---------------------------------------------------------------------------
// Coverage gate
// ---------------------------------------------------------------------------

/// Every golden check, so the coverage gate can run them all itself.
const ALL_CHECKS: &[fn()] = &[
    common_protocol,
    worker_common_values,
    worker_derived_path,
    worker_realisations,
    worker_build_result,
    worker_keyed_build_result,
    worker_path_info,
    worker_small_types,
    worker_client_handshake_info,
    worker_handshake,
    serve_common_values,
    serve_realisations,
    serve_build_result,
    serve_path_info,
    serve_build_options,
    serve_handshake,
];

/// Runs every check, then requires that each `.bin` upstream ships was
/// checked (or is a listed known gap) and that `CLAIMED` matches the
/// directories exactly.
#[test]
fn coverage_gate() {
    for check in ALL_CHECKS {
        check();
    }
    let checked = CHECKED.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let data = nix_src();
    let mut problems = Vec::new();
    for (dir, claimed) in CLAIMED {
        let mut on_disk: Vec<String> = std::fs::read_dir(data.join(dir))
            .unwrap_or_else(|e| panic!("listing {dir}: {e}"))
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".bin"))
            .collect();
        on_disk.sort();
        for f in &on_disk {
            let gap = KNOWN_GAPS.iter().any(|(d, g, _)| d == dir && g == f);
            if !claimed.contains(&f.as_str()) {
                problems.push(format!("{dir}/{f} is not claimed by any test"));
            } else if !gap && !checked.contains(&(dir.to_string(), f.clone())) {
                problems.push(format!("{dir}/{f} is claimed but no check reads it"));
            }
        }
        for f in *claimed {
            if !on_disk.iter().any(|d| d == f) {
                problems.push(format!("{dir}/{f} is claimed but missing upstream"));
            }
        }
    }
    for (dir, f, reason) in KNOWN_GAPS {
        eprintln!("known gap: {dir}/{f}: {reason}");
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
