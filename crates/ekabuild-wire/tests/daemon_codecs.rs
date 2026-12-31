//! Round trips of every operation's request and response codecs, at every
//! protocol version where their encoding changes: the client-side sync
//! encoder, the server-side async decoder, and back.

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::{
    BuildFailureStatus, BuildResult, ContentAddress, DerivedPath, DrvOutput, Hash, HashAlgo,
    KeyedBuildResult, OutputsSpec, Realisation, Signature, StorePath, UnkeyedRealisation,
    UnkeyedValidPathInfo, ValidPathInfo,
};
use ekabuild_wire::aio::ReadLimits;
use ekabuild_wire::daemon::{
    AddBuildLogRequest, AddMultipleToStoreRequest, AddPermRootRequest, AddSignaturesRequest,
    AddTextToStoreRequest, AddToStoreNarRequest, AddToStoreRequest, BasicDerivation,
    BuildDerivationRequest, BuildPathsRequest, ClientSettings, DerivationOutputRaw, DumpFormat,
    GcOptions, GcPaths, GcResults, MissingInfo, QueryValidPathsRequest, Request, Response,
    SubstitutablePathInfo, Verbosity, VerifyStoreRequest,
};
use ekabuild_wire::version::{
    FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS, FEATURE_NAMED_ACTIVITIES, FEATURE_OPEN_TELEMETRY,
    FEATURE_PROVENANCE, FEATURE_QUERY_ACTIVE_BUILDS, FEATURE_QUERY_PATH_INFOS,
    FEATURE_REALISATION_WITH_PATH, FEATURE_STRINGLY_RESULTS,
    FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE,
};
use ekabuild_wire::worker::{BuildMode, GcAction, Op};
use ekabuild_wire::{WireContext, WorkerVersion};

fn sp(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-{name}")).unwrap()
}

fn sp2(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("ffffffffffffffffffffffffffffffff-{name}")).unwrap()
}

fn paths() -> BTreeSet<StorePath> {
    [sp("a"), sp2("b")].into()
}

fn nar_hash() -> Hash {
    Hash::compute(HashAlgo::Sha256, b"nar")
}

fn sig() -> Signature {
    Signature::parse("cache.example.org-1:aGVsbG8=").unwrap()
}

fn unkeyed() -> UnkeyedValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(nar_hash());
    i.deriver = Some(sp("x.drv"));
    i.references = paths();
    i.registration_time = 1_700_000_000;
    i.nar_size = 1234;
    i.ultimate = true;
    i.sigs = [sig()].into();
    i.ca = Some(ContentAddress {
        method: ContentAddressMethod::NixArchive,
        hash: nar_hash(),
    });
    i
}

fn info() -> ValidPathInfo {
    ValidPathInfo {
        path: sp("info"),
        info: unkeyed(),
    }
}

/// Versions at which some encoding changes, plus the feature variants.
fn versions() -> Vec<WorkerVersion> {
    let mut v: Vec<_> = [
        18u8, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 33, 34, 35, 37, 38,
    ]
    .into_iter()
    .map(|m| WorkerVersion::new(1, m))
    .collect();
    v.push(WorkerVersion::latest());
    v.push(
        WorkerVersion::latest()
            .with_features([FEATURE_QUERY_PATH_INFOS, FEATURE_QUERY_ACTIVE_BUILDS]),
    );
    // Determinate's negotiated features (Decision 42 (i)).
    v.push(WorkerVersion::latest().with_features([
        FEATURE_PROVENANCE,
        FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE,
        FEATURE_OPEN_TELEMETRY,
        FEATURE_NAMED_ACTIVITIES,
        FEATURE_STRINGLY_RESULTS,
    ]));
    v
}

/// A provenance where `v` carries one (`provenance`), else none.
fn prov_at(v: &WorkerVersion) -> Option<String> {
    v.has_feature(FEATURE_PROVENANCE)
        .then(|| r#"{"type":"build","next":null}"#.to_owned())
}

fn unkeyed_at(v: &WorkerVersion) -> UnkeyedValidPathInfo {
    let mut i = unkeyed();
    i.provenance = prov_at(v);
    i
}

fn info_at(v: &WorkerVersion) -> ValidPathInfo {
    ValidPathInfo {
        path: sp("info"),
        info: unkeyed_at(v),
    }
}

fn derived_paths() -> Vec<DerivedPath> {
    vec![
        DerivedPath::Opaque(sp("src")),
        DerivedPath::built(sp("foo.drv"), OutputsSpec::names(["out", "dev"])),
    ]
}

fn requests(v: &WorkerVersion) -> Vec<Request> {
    let feature = v.has_feature(FEATURE_REALISATION_WITH_PATH);
    let gc_feature = v.has_feature(FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS);
    let mut reqs = vec![
        Request::IsValidPath(sp("a")),
        Request::QueryReferrers(sp("a")),
        Request::AddTextToStore(AddTextToStoreRequest {
            name: "t.txt".into(),
            text: "hello\nworld".into(),
            references: paths(),
        }),
        Request::BuildPaths(BuildPathsRequest {
            paths: derived_paths(),
            mode: BuildMode::Check,
        }),
        Request::BuildPathsWithResults(BuildPathsRequest {
            paths: derived_paths(),
            mode: BuildMode::Normal,
        }),
        Request::EnsurePath(sp("a")),
        Request::AddTempRoot(sp("a")),
        Request::AddIndirectRoot("/home/u/result".into()),
        Request::SyncWithGc,
        Request::FindRoots,
        Request::QueryDeriver(sp("a")),
        Request::SetOptions(ClientSettings {
            keep_failed: true,
            keep_going: false,
            try_fallback: true,
            verbosity: Verbosity::Talkative,
            max_build_jobs: 4,
            max_silent_time: 60,
            verbose_build: true,
            build_cores: 8,
            use_substitutes: true,
            overrides: [("sandbox".into(), "true".into()), ("a".into(), "".into())].into(),
        }),
        Request::SetOptions(ClientSettings::default()),
        Request::CollectGarbage(GcOptions {
            action: GcAction::DeleteSpecific,
            paths: GcPaths::Specific {
                paths: paths(),
                delete_referrers: gc_feature,
            },
            ignore_liveness: false,
            max_freed: u64::MAX,
        }),
        Request::CollectGarbage(GcOptions {
            action: GcAction::ReturnDead,
            paths: GcPaths::WholeStore,
            ignore_liveness: true,
            max_freed: 0,
        }),
        Request::QuerySubstitutablePathInfo(sp("a")),
        Request::QueryDerivationOutputs(sp("a.drv")),
        Request::QueryAllValidPaths,
        Request::QueryPathInfo(sp("a")),
        Request::QueryDerivationOutputNames(sp("a.drv")),
        Request::QueryPathFromHashPart("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q".into()),
        Request::QuerySubstitutablePathInfos(
            [
                (sp("a"), None),
                (
                    sp2("b"),
                    v.at_least(1, 22).then(|| ContentAddress {
                        method: ContentAddressMethod::Flat,
                        hash: nar_hash(),
                    }),
                ),
            ]
            .into(),
        ),
        Request::QueryValidPaths(QueryValidPathsRequest {
            paths: paths(),
            substitute: v.at_least(1, 27),
        }),
        Request::QuerySubstitutablePaths(paths()),
        Request::QueryValidDerivers(sp("a")),
        Request::OptimiseStore,
        Request::VerifyStore(VerifyStoreRequest {
            check_contents: true,
            repair: false,
        }),
        Request::BuildDerivation(BuildDerivationRequest {
            drv_path: sp("foo.drv"),
            drv: BasicDerivation {
                outputs: [
                    (
                        "out".into(),
                        DerivationOutputRaw {
                            path: "/nix/store/g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo".into(),
                            ..Default::default()
                        },
                    ),
                    (
                        "dev".into(),
                        DerivationOutputRaw {
                            path: String::new(),
                            hash_algo: "r:sha256".into(),
                            hash: String::new(),
                        },
                    ),
                ]
                .into(),
                input_srcs: paths(),
                platform: "x86_64-linux".into(),
                builder: "/bin/sh".into(),
                args: vec!["-c".into(), "echo hi > $out".into()],
                env: [("out".into(), "/x".into()), ("name".into(), "foo".into())].into(),
            },
            mode: BuildMode::Repair,
        }),
        Request::AddSignatures(AddSignaturesRequest {
            path: sp("a"),
            sigs: [sig()].into(),
        }),
        Request::NarFromPath(sp("a")),
        Request::AddToStoreNar(AddToStoreNarRequest {
            info: info_at(v),
            repair: true,
            dont_check_sigs: true,
        }),
        Request::QueryMissing(derived_paths()),
        Request::QueryDerivationOutputMap(sp("a.drv")),
        Request::AddMultipleToStore(AddMultipleToStoreRequest {
            repair: false,
            dont_check_sigs: true,
        }),
        Request::AddBuildLog(AddBuildLogRequest {
            drv_path: sp("foo.drv"),
        }),
        Request::AddPermRoot(AddPermRootRequest {
            path: sp("a"),
            gc_root: "/home/u/root".into(),
        }),
        Request::QueryActiveBuilds,
        Request::AddTempRoots(paths()),
        Request::QueryPathInfos(paths()),
    ];
    if v.at_least(1, 25) {
        for (method, dump) in [
            (ContentAddressMethod::Text, DumpFormat::Flat),
            (ContentAddressMethod::Flat, DumpFormat::Flat),
            (ContentAddressMethod::NixArchive, DumpFormat::Nar),
            (ContentAddressMethod::Git, DumpFormat::Nar),
        ] {
            reqs.push(Request::AddToStore(AddToStoreRequest {
                name: "foo".into(),
                method,
                hash_algo: HashAlgo::Sha256,
                references: paths(),
                repair: true,
                dump,
                provenance: prov_at(v),
            }));
        }
    } else {
        for (method, hash_algo) in [
            (ContentAddressMethod::NixArchive, HashAlgo::Sha256),
            (ContentAddressMethod::NixArchive, HashAlgo::Sha1),
            (ContentAddressMethod::Flat, HashAlgo::Sha256),
        ] {
            reqs.push(Request::AddToStore(AddToStoreRequest {
                name: "foo".into(),
                method,
                hash_algo,
                references: BTreeSet::new(),
                repair: false,
                dump: DumpFormat::Nar,
                provenance: None,
            }));
        }
    }
    if feature {
        let id = DrvOutput {
            drv_path: sp("foo.drv"),
            output_name: "out".into(),
        };
        reqs.push(Request::QueryRealisation(id.clone()));
        reqs.push(Request::RegisterDrvOutput(Realisation {
            id,
            value: UnkeyedRealisation {
                out_path: sp("foo"),
                signatures: [sig()].into(),
            },
        }));
    }
    reqs
}

fn ctx(v: &WorkerVersion) -> WireContext {
    WireContext::worker(v.clone())
}

#[tokio::test]
async fn requests_round_trip() {
    let mut count = 0;
    for v in versions() {
        let ctx = ctx(&v);
        let reqs = requests(&v);
        let ops: BTreeSet<Op> = reqs.iter().map(Request::op).collect();
        let want = if v.has_feature(FEATURE_REALISATION_WITH_PATH) {
            40
        } else {
            38
        };
        assert_eq!(ops.len(), want, "every served op has a request at {v}");
        for req in reqs {
            let mut bytes = Vec::new();
            req.write(&ctx, &mut bytes).unwrap();
            let mut s = bytes.as_slice();
            let op = Op::read(&mut s).unwrap();
            assert_eq!(op, req.op());
            let got = Request::read(op, &ctx, &mut s, ReadLimits::default())
                .await
                .unwrap_or_else(|e| panic!("{op:?} at {v}: {e:?}"));
            assert_eq!(got, req, "{op:?} at {v}");
            assert!(s.is_empty(), "{op:?} at {v}: trailing bytes");
            // Every truncation is an error, never a panic or a hang.
            for len in 0..bytes.len() - 8 {
                let mut t = &bytes[8..8 + len];
                assert!(
                    Request::read(op, &ctx, &mut t, ReadLimits::default())
                        .await
                        .is_err(),
                    "{op:?} at {v}: truncated to {len} decoded"
                );
            }
            count += 1;
        }
    }
    assert!(count > 700, "{count}");
}

#[tokio::test]
async fn legacy_encodings() {
    // QueryValidPaths < 1.27 has no substitute flag.
    let v = WorkerVersion::new(1, 26);
    let mut b = Vec::new();
    Request::QueryValidPaths(QueryValidPathsRequest {
        paths: paths(),
        substitute: true,
    })
    .write(&ctx(&v), &mut b)
    .unwrap();
    let mut s = &b[8..];
    let got = Request::read(Op::QueryValidPaths, &ctx(&v), &mut s, ReadLimits::default())
        .await
        .unwrap();
    assert_eq!(
        got,
        Request::QueryValidPaths(QueryValidPathsRequest {
            paths: paths(),
            substitute: false
        })
    );
    // `substitute` is read with `readInt`: 2 means true.
    let v = WorkerVersion::new(1, 38);
    let mut b = Vec::new();
    ekabuild_wire::WireEncode::encode(&paths(), &ctx(&v), &mut b).unwrap();
    b.extend_from_slice(&2u64.to_le_bytes());
    let got = Request::read(
        Op::QueryValidPaths,
        &ctx(&v),
        &mut b.as_slice(),
        ReadLimits::default(),
    )
    .await
    .unwrap();
    assert!(matches!(got, Request::QueryValidPaths(r) if r.substitute));

    // GC without the feature: an empty set means the whole store.
    let v = WorkerVersion::new(1, 37);
    let mut b = Vec::new();
    Request::CollectGarbage(GcOptions {
        action: GcAction::DeleteDead,
        paths: GcPaths::WholeStore,
        ignore_liveness: false,
        max_freed: 1,
    })
    .write(&ctx(&v), &mut b)
    .unwrap();
    let got = Request::read(
        Op::CollectGarbage,
        &ctx(&v),
        &mut &b[8..],
        ReadLimits::default(),
    )
    .await
    .unwrap();
    assert!(matches!(got, Request::CollectGarbage(o) if o.paths == GcPaths::WholeStore));

    // SetOptions: duplicate override names keep the first value.
    let mut b = Vec::new();
    for n in [0u64, 0, 0, 3, 1, 0, 1, 7, 0, 0, 1, 1, 2] {
        b.extend_from_slice(&n.to_le_bytes());
    }
    for s in ["k", "first", "k", "second"] {
        ekabuild_wire::primitives::write_string(&mut b, s).unwrap();
    }
    let got = Request::read(
        Op::SetOptions,
        &ctx(&v),
        &mut b.as_slice(),
        ReadLimits::default(),
    )
    .await
    .unwrap();
    let Request::SetOptions(s) = got else {
        panic!()
    };
    assert_eq!(s.overrides["k"], "first");
    assert!(!s.verbose_build);
    assert_eq!(s.verbosity, Verbosity::Info);

    // AddToStore < 1.25: `fixed = 0` means sha256 + NAR whatever follows;
    // `recursive > 1` is refused.
    let v = WorkerVersion::new(1, 24);
    let mut b = Vec::new();
    ekabuild_wire::primitives::write_string(&mut b, "n").unwrap();
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    ekabuild_wire::primitives::write_string(&mut b, "md5").unwrap();
    let got = Request::read(
        Op::AddToStore,
        &ctx(&v),
        &mut b.as_slice(),
        ReadLimits::default(),
    )
    .await
    .unwrap();
    assert!(matches!(got, Request::AddToStore(a)
        if a.method == ContentAddressMethod::NixArchive && a.hash_algo == HashAlgo::Sha256));
    let mut b = Vec::new();
    ekabuild_wire::primitives::write_string(&mut b, "n").unwrap();
    b.extend_from_slice(&1u64.to_le_bytes());
    b.extend_from_slice(&2u64.to_le_bytes());
    ekabuild_wire::primitives::write_string(&mut b, "sha256").unwrap();
    let e = Request::read(
        Op::AddToStore,
        &ctx(&v),
        &mut b.as_slice(),
        ReadLimits::default(),
    )
    .await
    .unwrap_err();
    assert!(!e.after_start_work);
    assert!(e.error.msg.contains("unsupported FileIngestionMethod"));

    // AddToStore >= 1.25 with a bad method: recoverable, after startWork.
    let v = WorkerVersion::new(1, 38);
    let mut b = Vec::new();
    for s in ["n", "bogus:sha256"] {
        ekabuild_wire::primitives::write_string(&mut b, s).unwrap();
    }
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    let e = Request::read(
        Op::AddToStore,
        &ctx(&v),
        &mut b.as_slice(),
        ReadLimits::default(),
    )
    .await
    .unwrap_err();
    assert!(e.after_start_work);

    // Realisation ops without the feature fail without reading anything.
    let mut empty: &[u8] = &[];
    assert!(
        Request::read(
            Op::QueryRealisation,
            &ctx(&v),
            &mut empty,
            ReadLimits::default()
        )
        .await
        .is_err()
    );

    // AddToStoreNar accepts any hash encoding.
    let mut b = Vec::new();
    let mut req = AddToStoreNarRequest {
        info: info(),
        repair: false,
        dont_check_sigs: false,
    };
    req.info.info.ca = None;
    let c = ctx(&v);
    ekabuild_wire::WireEncode::encode(&req.info.path, &c, &mut b).unwrap();
    ekabuild_wire::WireEncode::encode(&req.info.info.deriver, &c, &mut b).unwrap();
    ekabuild_wire::primitives::write_string(
        &mut b,
        &nar_hash().to_string_as(ekabuild_core::HashFormat::Sri, true),
    )
    .unwrap();
    let mut rest = Vec::new();
    Request::AddToStoreNar(req.clone())
        .write(&c, &mut rest)
        .unwrap();
    // Skip op, path, deriver and hash of our own encoding.
    let mut s = &rest[8..];
    let _: StorePath = ekabuild_wire::WireDecode::decode(&c, &mut s).unwrap();
    let _: Option<StorePath> = ekabuild_wire::WireDecode::decode(&c, &mut s).unwrap();
    let _: String = ekabuild_wire::WireDecode::decode(&c, &mut s).unwrap();
    b.extend_from_slice(s);
    let got = Request::read(
        Op::AddToStoreNar,
        &c,
        &mut b.as_slice(),
        ReadLimits::default(),
    )
    .await
    .unwrap();
    assert_eq!(got, Request::AddToStoreNar(req));
}

fn responses(v: &WorkerVersion) -> Vec<(Op, Response)> {
    let failure = BuildResult::failure(BuildFailureStatus::PermanentFailure, "nope");
    let mut out = vec![
        (Op::SetOptions, Response::None),
        (Op::AddToStoreNar, Response::None),
        (Op::BuildPaths, Response::Ack),
        (Op::AddTempRoots, Response::Ack),
        (Op::IsValidPath, Response::Bool(true)),
        (Op::VerifyStore, Response::Bool(false)),
        (Op::AddTextToStore, Response::Path(sp("t"))),
        (Op::QueryDeriver, Response::OptPath(None)),
        (Op::QueryPathFromHashPart, Response::OptPath(Some(sp("a")))),
        (Op::QueryAllValidPaths, Response::PathSet(paths())),
        (Op::QueryValidPaths, Response::PathSet(BTreeSet::new())),
        (
            Op::QueryDerivationOutputNames,
            Response::StringSet(["out".to_owned(), "dev".to_owned()].into()),
        ),
        (Op::AddPermRoot, Response::String("/root".into())),
        (Op::QueryActiveBuilds, Response::String("[]".into())),
        (Op::QueryPathInfo, Response::PathInfo(None)),
        (Op::QueryPathInfo, Response::PathInfo(Some(unkeyed_at(v)))),
        (
            Op::QueryPathInfos,
            Response::PathInfos(vec![info_at(v), info()]),
        ),
        (
            Op::QueryDerivationOutputMap,
            Response::OutputMap(
                [("out".to_owned(), Some(sp("o"))), ("dev".to_owned(), None)].into(),
            ),
        ),
        (
            Op::FindRoots,
            Response::Roots(
                [
                    (sp("a"), ["/r1".to_owned(), "{censored}".to_owned()].into()),
                    (sp2("b"), ["/r2".to_owned()].into()),
                ]
                .into(),
            ),
        ),
        (
            Op::CollectGarbage,
            Response::Gc(GcResults {
                paths: ["/nix/store/x".to_owned(), "/nix/store/.links/y".to_owned()].into(),
                bytes_freed: 99,
            }),
        ),
        (
            Op::QuerySubstitutablePathInfo,
            Response::SubstitutablePathInfo(None),
        ),
        (
            Op::QuerySubstitutablePathInfo,
            Response::SubstitutablePathInfo(Some(SubstitutablePathInfo {
                deriver: Some(sp("d.drv")),
                references: paths(),
                download_size: 1,
                nar_size: 2,
            })),
        ),
        (
            Op::QuerySubstitutablePathInfos,
            Response::SubstitutablePathInfos(BTreeMap::from([(
                sp("a"),
                SubstitutablePathInfo {
                    deriver: None,
                    references: BTreeSet::new(),
                    download_size: 3,
                    nar_size: 4,
                },
            )])),
        ),
        (
            Op::QueryMissing,
            Response::Missing(MissingInfo {
                will_build: paths(),
                will_substitute: BTreeSet::new(),
                unknown: [sp("u")].into(),
                download_size: 5,
                nar_size: 6,
            }),
        ),
        (Op::BuildDerivation, Response::BuildResult(failure.clone())),
        (
            Op::BuildPathsWithResults,
            Response::KeyedBuildResults(vec![
                KeyedBuildResult {
                    path: DerivedPath::Opaque(sp("src")),
                    result: failure.clone(),
                },
                KeyedBuildResult {
                    path: DerivedPath::built(sp("foo.drv"), OutputsSpec::names(["out"])),
                    result: failure,
                },
            ]),
        ),
    ];
    if v.at_least(1, 25) {
        out.push((Op::AddToStore, Response::ValidPathInfo(info_at(v))));
    } else {
        out.push((Op::AddToStore, Response::Path(sp("a"))));
    }
    if v.has_feature(FEATURE_REALISATION_WITH_PATH) {
        out.push((Op::QueryRealisation, Response::Realisation(None)));
        out.push((
            Op::QueryRealisation,
            Response::Realisation(Some(UnkeyedRealisation {
                out_path: sp("o"),
                signatures: [sig()].into(),
            })),
        ));
    }
    out
}

#[tokio::test]
async fn responses_round_trip() {
    for v in versions() {
        let ctx = ctx(&v);
        for (op, resp) in responses(&v) {
            let mut bytes = Vec::new();
            resp.encode(&ctx, &mut bytes).unwrap();
            let got = Response::decode(op, &ctx, &mut bytes.as_slice()).unwrap();
            assert_eq!(got, resp, "{op:?} at {v}");
            // The async reader finds the same boundary.
            let mut stream = bytes.clone();
            stream.extend_from_slice(b"next op!");
            let mut s = stream.as_slice();
            let got = Response::read(op, &ctx, &mut s, ReadLimits::default())
                .await
                .unwrap_or_else(|e| panic!("{op:?} at {v}: {e}"));
            assert_eq!(got, resp, "{op:?} at {v}");
            assert_eq!(s, b"next op!", "{op:?} at {v}");
            for len in 0..bytes.len() {
                let mut t = &bytes[..len];
                assert!(
                    Response::read(op, &ctx, &mut t, ReadLimits::default())
                        .await
                        .is_err(),
                    "{op:?} at {v}: truncated to {len}"
                );
            }
        }
    }
}

#[test]
fn response_layouts() {
    let ctx = ctx(&WorkerVersion::latest());
    let mut b = Vec::new();
    Response::Ack.encode(&ctx, &mut b).unwrap();
    assert_eq!(b, 1u64.to_le_bytes());
    // FindRoots: total link count, then (link, target) pairs.
    let mut b = Vec::new();
    Response::Roots([(sp("a"), ["/x".to_owned(), "/y".to_owned()].into())].into())
        .encode(&ctx, &mut b)
        .unwrap();
    assert_eq!(&b[..8], &2u64.to_le_bytes());
    // GC: paths, bytes freed, obsolete 0.
    let mut b = Vec::new();
    Response::Gc(GcResults::default())
        .encode(&ctx, &mut b)
        .unwrap();
    assert_eq!(b, [0u8; 24]);
}
