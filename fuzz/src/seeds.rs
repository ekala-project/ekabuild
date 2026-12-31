//! Seed corpora, generated from this repository's own encoders (never
//! copied from upstream test data, which is LGPL). `cargo run --bin
//! gen-corpus` writes them to `corpus/<target>/`.

use std::collections::BTreeSet;
use std::io::Write;
use std::sync::{Arc, OnceLock};

use ekabuild_core::{
    ContentAddress, ContentAddressMethod, Hash, HashAlgo, HashFormat, Signature, StoreDir,
    StorePath, nix32,
};
use ekabuild_nar::NarWriter;
use ekabuild_subst::NarInfo;
use ekabuild_subst::compression::Compression;
use ekabuild_wire::cas::{
    self, DeltaWant, InventoryDelta, ObjectKey, PathManifestBody, PushSummary, StageResult,
    SyncItem, SyncRequest, SyncTrailer,
};
use ekabuild_wire::daemon::{
    AddSignaturesRequest, AddTextToStoreRequest, QueryValidPathsRequest, Request,
};
use ekabuild_wire::peer::{
    FetchItem, FetchSource, FetchStatus, Grant, NodeInfo, OrchestratorShare, PeerFetchReport,
    PeerFetchRequest, PeerLoad, RefuseReason, ReserveAnswer, ReserveRequest, ReserveStatusReport,
    ReserveStatusRequest, ReserveToken, Sample, SampleDelta, SignedGrant, WatchEntry, WatchRequest,
};
use ekabuild_wire::primitives::write_u64;
use ekabuild_wire::trees::{self, TreeAddRequest, TreeAddResult};
use ekabuild_wire::version::FEATURE_REALISATION_WITH_PATH;
use ekabuild_wire::worker::{Op, WORKER_MAGIC_1};
use ekabuild_wire::{WireContext, WorkerVersion};
use ekacas::fingerprint::cas_root;
use ekacas::pack::{ObjectKind, PackBuilder, prepare_record};
use ekacas::{
    BaseContent, BlobDigest, BlobIndex, Delta, Digest, Directory, DirectoryDigest, Layout, Listing,
    Location, ManifestV2, Name, Node, PathManifest, SecretKey, Statement, SymlinkTarget, Tree,
};

use crate::checks::{BODIES, Body};

/// The seeds of `target` (a name of [`crate::TARGETS`]).
pub fn corpus(target: &str) -> Vec<Vec<u8>> {
    match target {
        "nar_parse" | "nar_restore" | "nar_ingest" => nars(),
        "derivation" => derivations(),
        "narinfo" => narinfos(),
        "worker_request" => worker_requests(),
        "worker_session" => [18, 25, 34, 37, 38].map(valid_session).to_vec(),
        "private_ops" => private_bodies(),
        "cas_record_stream" => vec![record_stream()],
        "sync_request" => sync_requests(),
        "sync_stream" | "sync_roundtrip" => sync_streams(),
        "stage_results" => vec![cas::encode_stage_results(&stage_results())],
        "ekacas_directory" => vec![sample_directory().encode(), Directory::new().encode()],
        "ekacas_blob_index" => vec![big_index().encode()],
        "ekacas_record" => {
            let mut v = records();
            v.push(delta_value().record().bytes);
            v
        }
        "ekacas_pack" => {
            let mut pb = PackBuilder::published();
            for r in records() {
                let (h, _, raw) = ekacas::pack::parse_record_raw(&r).expect("record");
                let rec = prepare_record(h.kind, h.digest, &raw).expect("prepare");
                pb.push(&rec);
            }
            let mut dp = PackBuilder::published();
            dp.push(&delta_value().record());
            vec![pb.finish(), dp.finish()]
        }
        "ekacas_delta" => vec![delta_value().encode()],
        "ekacas_manifest_v1" => vec![manifest().encode_content().expect("ekm.v1")],
        "ekacas_manifest_v2" => manifests_v2(),
        "ekacas_listing" => vec![listing().encode_content().expect("EKC1")],
        "ekacas_files" => vec![
            manifest().encode().expect("ekm.v1"),
            ManifestV2::full(&manifest())
                .expect("full")
                .encode()
                .expect("ekm.v2"),
            listing().encode().expect("EKC1"),
        ],
        "ekacas_cas_root" => vec![
            cas_root(&sample_directory().as_node()).into_bytes(),
            cas_root(&Node::File {
                digest: BlobDigest::of(b"f"),
                size: 1,
                executable: true,
            })
            .into_bytes(),
            cas_root(&Node::Symlink {
                target: SymlinkTarget::new(b"../x".to_vec()).expect("target"),
            })
            .into_bytes(),
        ],
        "ekacas_cas_sig" => {
            let k = key();
            let st = statement();
            let pk = k.to_public_key().expect("public key");
            vec![format!("{}\n{}", st.sign_cas(&k), pk.to_string_repr()).into_bytes()]
        }
        _ => Vec::new(),
    }
}

/// Deterministic pseudo-random bytes.
fn noise(label: &str, len: usize) -> Vec<u8> {
    let mut h = blake3::Hasher::new_keyed(&[0x5f; 32]);
    h.update(label.as_bytes());
    let mut out = vec![0u8; len];
    h.finalize_xof().fill(&mut out);
    out
}

const H: &str = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q";

fn sp(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("{H}-{name}")).expect("store path")
}

// ---------------------------------------------------------------------------
// NAR
// ---------------------------------------------------------------------------

enum T {
    File(bool, Vec<u8>),
    Symlink(&'static [u8]),
    Dir(Vec<(&'static [u8], T)>),
}

fn write_nar<W: Write>(w: &mut NarWriter<W>, t: &T) {
    match t {
        T::File(x, c) => {
            w.file(*x, c.len() as u64).expect("file");
            w.write_all(c).expect("contents");
        }
        T::Symlink(target) => w.symlink(target).expect("symlink"),
        T::Dir(entries) => {
            w.directory().expect("directory");
            for (n, child) in entries {
                w.entry(n).expect("entry");
                write_nar(w, child);
            }
            w.end_directory().expect("end");
        }
    }
}

fn to_nar(t: &T) -> Vec<u8> {
    let mut w = NarWriter::new(Vec::new()).expect("nar");
    write_nar(&mut w, t);
    w.finish().expect("finish")
}

fn nars() -> Vec<Vec<u8>> {
    [
        T::File(false, b"hello\n".to_vec()),
        T::File(true, Vec::new()),
        T::Symlink(b"../target"),
        T::Dir(Vec::new()),
        T::Dir(vec![
            (b"a", T::File(true, b"#!/bin/sh\necho hi\n".to_vec())),
            (b"b.txt", T::File(false, noise("nar", 300))),
            (b"lib", T::Dir(vec![(b"link", T::Symlink(b"/nix/store/x"))])),
            (b"z", T::Dir(vec![(b"e", T::Dir(Vec::new()))])),
        ]),
    ]
    .iter()
    .map(to_nar)
    .collect()
}

// ---------------------------------------------------------------------------
// Derivations, narinfo
// ---------------------------------------------------------------------------

fn derivations() -> Vec<Vec<u8>> {
    let hash = Hash::compute(HashAlgo::Sha256, b"fixed");
    let dir = StoreDir::default();
    let fixed = dir
        .make_fixed_output_path(
            "foo",
            ContentAddressMethod::NixArchive,
            &hash,
            &Default::default(),
            false,
        )
        .expect("fixed path");
    vec![
        format!(
            "Derive([(\"dev\",\"/nix/store/{H}-foo-dev\",\"\",\"\"),(\"out\",\"/nix/store/{H}-foo\",\"\",\"\")],\
             [(\"/nix/store/{H}-dep.drv\",[\"lib\",\"out\"])],[\"/nix/store/{H}-src\"],\
             \"x86_64-linux\",\"/bin/sh\",[\"-c\",\"echo \\\"hi\\\"\\n\\t\\\\done\"],\
             [(\"dev\",\"/nix/store/{H}-foo-dev\"),(\"out\",\"/nix/store/{H}-foo\"),(\"x\",\"a\\rb\")])"
        )
        .into_bytes(),
        format!(
            "Derive([(\"out\",\"{}\",\"r:sha256\",\"{}\")],\
             [],[],\"builtin\",\"builtin:fetchurl\",[],[(\"url\",\"http://example.org/\")])",
            dir.display(&fixed),
            hash.to_string_as(HashFormat::Base16, false)
        )
        .into_bytes(),
        format!(
            "Derive([(\"out\",\"\",\"r:sha256\",\"\")],[(\"/nix/store/{H}-a.drv\",[\"out\"])],[],\
             \"x86_64-linux\",\"/bin/sh\",[],[(\"__json\",\"{{\\\"a\\\":[1,{{\\\"b\\\":null}}]}}\")])"
        )
        .into_bytes(),
        b"Derive([(\"out\",\"\",\"r:sha256\",\"impure\")],[],[],\"x\",\"b\",[],[])".to_vec(),
        format!(
            "DrvWithVersion(\"xp-dyn-drv\",[(\"out\",\"\",\"\",\"\")],\
             [(\"/nix/store/{H}-d.drv\",([\"out\"],[(\"x\",[\"y\"]),(\"z\",([],[(\"w\",[\"v\"])]))]))],\
             [],\"x\",\"b\",[],[])"
        )
        .into_bytes(),
    ]
}

fn core_sig(name: &str, seed: u8) -> Signature {
    let s = SecretKey::from_seed(name, &[seed; 32]).sign(b"fingerprint");
    Signature::parse(&s.to_string()).expect("signature")
}

fn narinfos() -> Vec<Vec<u8>> {
    let dir = StoreDir::default();
    let path = |seed: u8, n: &str| {
        StorePath::from_base_name(&format!("{}-{n}", nix32::encode(&[seed; 20]))).expect("path")
    };
    let mut out = Vec::new();
    for (i, compression) in Compression::ALL.iter().enumerate() {
        let i = i as u8;
        let n = NarInfo {
            path: path(i, "hello-2.12"),
            url: format!("nar/{i}.nar"),
            compression: *compression,
            file_hash: i
                .is_multiple_of(2)
                .then(|| Hash::compute(HashAlgo::Sha256, &[i])),
            file_size: 1000 + u64::from(i),
            nar_hash: Hash::compute(HashAlgo::Sha256, b"nar"),
            nar_size: 4096,
            references: [path(i, "hello-2.12"), path(200, "glibc-2.40")].into(),
            deriver: (i % 2 == 1).then(|| path(7, "hello-2.12.drv")),
            sigs: [core_sig("cache.example.org-1", i)].into(),
            ca: (i == 0).then(|| ContentAddress {
                method: ContentAddressMethod::NixArchive,
                hash: Hash::compute(HashAlgo::Sha256, b"ca"),
            }),
            extra: Vec::new(),
        };
        out.push(n.to_string(&dir).into_bytes());
    }
    // ekabuild's CAS fields ride along as unknown fields.
    let mut with_cas = String::from_utf8(out[0].clone()).expect("utf-8");
    with_cas.push_str(&format!(
        "CASRoot: {}\nCASSig: {}\n",
        cas_root(&sample_directory().as_node()),
        statement().sign_cas(&key())
    ));
    out.push(with_cas.into_bytes());
    out
}

// ---------------------------------------------------------------------------
// Worker protocol
// ---------------------------------------------------------------------------

fn sig() -> Signature {
    core_sig("cache.example.org-1", 3)
}

fn requests() -> Vec<Request> {
    vec![
        Request::IsValidPath(sp("a")),
        Request::QueryValidPaths(QueryValidPathsRequest {
            paths: [sp("a"), sp("b")].into(),
            substitute: false,
        }),
        Request::AddTextToStore(AddTextToStoreRequest {
            name: "t".into(),
            text: "contents".into(),
            references: [sp("a")].into(),
        }),
        Request::AddTempRoot(sp("b")),
        Request::QueryPathFromHashPart(H.into()),
        Request::AddSignatures(AddSignaturesRequest {
            path: sp("a"),
            sigs: [sig()].into(),
        }),
        Request::QueryReferrers(sp("a")),
    ]
}

/// `[selector, op index, arguments…]` for [`crate::checks::worker_request`]
/// (selector `0x34`: protocol 1.38 with `realisation-with-path`).
fn worker_requests() -> Vec<Vec<u8>> {
    let sel = 0x20 | 20; // 1.38, realisation-with-path
    let ctx = WireContext::worker(
        WorkerVersion::new(1, 38).with_features([FEATURE_REALISATION_WITH_PATH]),
    );
    let mut out = Vec::new();
    for req in requests() {
        let mut v = Vec::new();
        req.write(&ctx, &mut v).expect("write");
        let op = req.op();
        let idx = Op::ALL.iter().position(|o| *o == op).expect("op") as u8;
        let mut seed = vec![sel, idx];
        seed.extend_from_slice(&v[8..]);
        out.push(seed);
    }
    out
}

fn client_prefix(minor: u8) -> Vec<u8> {
    let mut v = Vec::new();
    write_u64(&mut v, WORKER_MAGIC_1).expect("write");
    write_u64(&mut v, 0x100 | u64::from(minor)).expect("write");
    if minor >= 38 {
        ekabuild_wire::primitives::write_strings(&mut v, [FEATURE_REALISATION_WITH_PATH])
            .expect("write");
    }
    write_u64(&mut v, 0).expect("write");
    write_u64(&mut v, 0).expect("write");
    v
}

fn valid_session(minor: u8) -> Vec<u8> {
    let ctx = WireContext::worker(
        WorkerVersion::new(1, minor).with_features([FEATURE_REALISATION_WITH_PATH]),
    );
    let mut v = client_prefix(minor);
    for req in requests() {
        req.write(&ctx, &mut v).expect("write");
    }
    v
}

// ---------------------------------------------------------------------------
// Private operations
// ---------------------------------------------------------------------------

fn obj_key(kind: u8, seed: &[u8]) -> ObjectKey {
    let mut k = [0u8; 33];
    k[0] = kind;
    k[1..].copy_from_slice(Digest::of(seed).as_bytes());
    k
}

fn grant() -> SignedGrant {
    SignedGrant {
        grant: Grant {
            issuer: [1; 32],
            subject: [2; 32],
            source: [3; 32],
            paths: vec![sp("a"), sp("b")],
            expiry: 1_700_000_000,
            nonce: [4; 16],
        },
        signature: [5; 64],
    }
}

fn watch_entry() -> WatchEntry {
    WatchEntry {
        inventory: InventoryDelta {
            epoch: 7,
            seq: 42,
            full: false,
            added: vec![sp("a"), sp("b")],
            removed: vec![sp("c")],
            roots: Vec::new(),
        },
        samples: Some(SampleDelta {
            full: true,
            added: vec![Sample {
                digest: [9; 32],
                stored_len: 100,
            }],
            removed: vec![[8; 32]],
            paths: vec![(sp("a"), vec![[9; 32], [10; 32]])],
        }),
        roots: false,
    }
}

fn reserve_answers() -> Vec<ReserveAnswer> {
    let token = ReserveToken { epoch: 3, id: 9 };
    vec![
        ReserveAnswer::Granted {
            token,
            expires_ms: 5000,
        },
        ReserveAnswer::Queued {
            token,
            position: 2,
            eta_ms: 900,
        },
        ReserveAnswer::Bound { token },
        ReserveAnswer::Refused {
            reason: RefuseReason::QueueFull,
            message: "full".into(),
        },
    ]
}

fn pack_and_records() -> (Vec<u8>, Vec<Vec<u8>>) {
    let raw = b"chunk chunk chunk chunk chunk chunk chunk chunk".repeat(8);
    let recs = vec![
        prepare_record(ObjectKind::Chunk, Digest::of(b"c"), b"c").expect("record"),
        prepare_record(ObjectKind::Chunk, Digest::of(&raw), &raw).expect("record"),
    ];
    let mut pb = PackBuilder::published();
    for r in &recs {
        pb.push(r);
    }
    (pb.finish(), recs.into_iter().map(|r| r.bytes).collect())
}

fn record_stream() -> Vec<u8> {
    let (_, recs) = pack_and_records();
    let mut out = Vec::new();
    for r in &recs {
        cas::encode_record_entry(&mut out, r);
    }
    cas::encode_absent_entry(&mut out, &obj_key(1, b"gone"));
    out
}

fn body(b: Body) -> Vec<Vec<u8>> {
    let one = |v: Vec<u8>| vec![v];
    match b {
        Body::DeltaWants => one(cas::encode_delta_wants(&[
            DeltaWant {
                base: [1; 32],
                target: [2; 32],
                budget: 1 << 20,
            },
            DeltaWant {
                base: [3; 32],
                target: [4; 32],
                budget: 0,
            },
        ])),
        Body::DeltaAnswers(n) => {
            let v: Vec<Option<Vec<u8>>> = (0..n)
                .map(|i| (i % 2 == 1).then(|| b"EKOB....".to_vec()))
                .collect();
            one(cas::encode_delta_answers(&v))
        }
        Body::Manifests => one(cas::encode_manifests(&[PathManifestBody {
            path: sp("a"),
            manifest: b"EKM1 manifest bytes".to_vec(),
            keys: vec![obj_key(1, b"x"), obj_key(2, b"y")],
        }])),
        Body::Adopt => one(cas::encode_adopt(&[
            b"m1".to_vec(),
            Vec::new(),
            b"m3".to_vec(),
        ])),
        Body::Adopted => one(cas::encode_adopted(&[
            (sp("a"), None),
            (sp("b"), Some("bad".into())),
        ])),
        Body::Inventory => one(watch_entry().inventory.encode()),
        Body::PushSummary => one(PushSummary {
            received: 10,
            stored: 8,
            rejected: 1,
            commits: 2,
        }
        .encode()),
        Body::Pack => one(pack_and_records().0),
        Body::NodeInfo => one(NodeInfo {
            version: "2.37.0+ekabuild".into(),
            systems: vec!["x86_64-linux".into(), "i686-linux".into()],
            features: vec!["kvm".into(), "big-parallel".into()],
            mandatory_features: vec![],
            cores: 16,
            memory: 64 << 30,
            chunker: (4096, 16384, 65536),
            sample_divisor: ekacas::SAMPLE_DIVISOR,
            store_dir: "/nix/store".into(),
            signing_keys: vec!["cache.example.org-1:AAAA".into()],
            trusted_keys: vec![],
            roles: vec!["build".into(), "fetch".into()],
        }
        .encode()),
        Body::PeerLoad => one(PeerLoad {
            slots_free: 1,
            slots_total: 4,
            psi_cpu: 120,
            ..PeerLoad::default()
        }
        .encode()),
        Body::WatchRequest => one(WatchRequest {
            epoch: 1,
            seq: 2,
            samples: true,
            roots: false,
        }
        .encode()),
        Body::WatchEntry(samples) => {
            let mut e = watch_entry();
            if !samples {
                e.samples = None;
            }
            one(e.encode())
        }
        Body::Grant => one(grant().grant.encode()),
        Body::SignedGrant => one(grant().encode()),
        Body::FetchRequest => one(PeerFetchRequest {
            grant: grant(),
            source: FetchSource {
                node: [6; 32],
                addrs: vec!["192.0.2.1:4433".into(), "[2001:db8::1]:4433".into()],
                relay: Some("https://relay.example.org/".into()),
            },
            items: vec![FetchItem {
                path: sp("a"),
                nar_hash: Hash::compute(HashAlgo::Sha256, b"nar"),
                nar_size: 1234,
                references: [sp("a"), sp("b")].into(),
                sigs: [sig()].into(),
            }],
        }
        .encode()),
        Body::FetchReport => one(PeerFetchReport {
            results: vec![
                (sp("a"), FetchStatus::Done),
                (sp("b"), FetchStatus::Unreachable("timeout".into())),
                (sp("c"), FetchStatus::Rejected("bad sig".into())),
            ],
            bytes: 1 << 30,
            micros: 5,
            resumes: 1,
        }
        .encode()),
        Body::ReserveToken => one(ReserveToken { epoch: 1, id: 2 }.encode()),
        Body::ReserveRequest => one(ReserveRequest {
            system: "x86_64-linux".into(),
            features: vec!["kvm".into()],
            cpus: 4,
            memory: 1 << 30,
            est_ms: 60_000,
            orchestrator: "orch-1".into(),
            ttl_ms: 30_000,
        }
        .encode()),
        Body::ReserveAnswer => reserve_answers()
            .iter()
            .map(ReserveAnswer::encode)
            .collect(),
        Body::ReserveStatusRequest => one(ReserveStatusRequest {
            token: Some(ReserveToken { epoch: 1, id: 2 }),
            wait_ms: 100,
        }
        .encode()),
        Body::ReserveStatusReport => one(ReserveStatusReport {
            answer: Some(reserve_answers()[1].clone()),
            slots: 4,
            free: 1,
            shares: vec![OrchestratorShare {
                orchestrator: "orch-1".into(),
                weight_milli: 1000,
                granted: 1,
                bound: 0,
                queued: 2,
                dominant_milli: 250,
            }],
        }
        .encode()),
        Body::TreesAdd => one(trees::encode_add(&tree_requests()).expect("encode_add")),
        Body::TreesAdded(n) => one(trees::encode_added(&tree_results()[..n])),
    }
}

fn tree_requests() -> Vec<TreeAddRequest> {
    vec![
        TreeAddRequest {
            name: "hello-1.0".into(),
            method: ContentAddressMethod::NixArchive,
            algo: HashAlgo::Sha256,
            root: Node::Directory {
                digest: DirectoryDigest::from_bytes([1; 32]),
                size: 3,
            },
            references: [sp("a")].into(),
        },
        TreeAddRequest {
            name: "file".into(),
            method: ContentAddressMethod::Flat,
            algo: HashAlgo::Sha1,
            root: Node::File {
                digest: BlobDigest::from_bytes([2; 32]),
                size: 10,
                executable: true,
            },
            references: BTreeSet::new(),
        },
    ]
}

fn tree_results() -> Vec<TreeAddResult> {
    vec![
        TreeAddResult::Valid {
            path: sp("hello-1.0"),
            nar_hash: [7; 32],
            nar_size: 120,
        },
        TreeAddResult::Missing(vec![obj_key(1, b"c"), obj_key(2, b"d")]),
        TreeAddResult::Failed("no such object".into()),
    ]
}

/// `[body index, body…]` for every body decoder.
fn private_bodies() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (i, b) in BODIES.iter().enumerate() {
        for s in body(*b) {
            let mut v = vec![i as u8];
            v.extend_from_slice(&s);
            out.push(v);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// CasSync / CasStage
// ---------------------------------------------------------------------------

fn sync_requests() -> Vec<Vec<u8>> {
    vec![
        SyncRequest::default().encode(),
        SyncRequest {
            want: vec![sp("glibc-2.40"), sp("hello-2.12")],
            have: vec![(sp("hello-2.11"), [7; 32]), (sp("glibc-2.39"), [8; 32])],
            deltas: true,
            budget: 64 << 20,
        }
        .encode(),
    ]
}

fn stage_results() -> Vec<(StorePath, StageResult)> {
    vec![
        (sp("a"), StageResult::Adopted),
        (sp("b"), StageResult::Refused("no signature".into())),
        (
            sp("c"),
            StageResult::Missing(vec![obj_key(1, b"x"), obj_key(2, b"y")]),
        ),
        (sp("d"), StageResult::NoTree),
    ]
}

/// A sender's stream for two paths: a based and a complete manifest, a
/// delta, objects, an absent key, path ends, a trailer.
fn sync_streams() -> Vec<Vec<u8>> {
    let m = manifest();
    let base = BaseContent::of(&m.tree, &m.statement.root);
    let based = ManifestV2::based(&m, &format!("/nix/store/{H}-hello-2.11"), &base)
        .expect("based")
        .encode()
        .expect("ekm.v2");
    let full = ManifestV2::full(&m)
        .expect("full")
        .encode()
        .expect("ekm.v2");
    let mut items = vec![
        SyncItem::Manifest {
            path: sp("glibc-2.40"),
            manifest: full,
        },
        SyncItem::Delta(delta_value().record().bytes),
    ];
    items.extend(records().into_iter().map(SyncItem::Record));
    items.extend([
        SyncItem::Absent(obj_key(1, b"gone")),
        SyncItem::PathDone(sp("glibc-2.40")),
        SyncItem::Manifest {
            path: sp("hello-2.12"),
            manifest: based,
        },
        SyncItem::PathDone(sp("hello-2.12")),
        SyncItem::Unavailable(sp("missing-1")),
        SyncItem::Trailer(SyncTrailer {
            paths: 2,
            based: 1,
            objects: 4,
            object_bytes: 1000,
            deltas: 1,
            delta_bytes: 80,
            skipped: 3,
        }),
    ]);
    let mut out = Vec::new();
    for i in &items {
        cas::encode_sync_item(&mut out, i);
    }
    vec![out]
}

// ---------------------------------------------------------------------------
// ekacas
// ---------------------------------------------------------------------------

fn name(s: &str) -> Name {
    Name::new(s.as_bytes()).expect("name")
}

/// A directory with every node kind (its file digests are not of real
/// contents; directory.v1 doesn't check them).
fn sample_directory() -> Directory {
    let mut sub = Directory::new();
    sub.insert(
        name("link"),
        Node::Symlink {
            target: SymlinkTarget::new(b"../a".to_vec()).expect("target"),
        },
    )
    .expect("insert");
    let mut d = Directory::new();
    d.insert(
        name("a"),
        Node::File {
            digest: BlobDigest::of(b"a"),
            size: 1,
            executable: true,
        },
    )
    .expect("insert");
    d.insert(name("sub"), sub.as_node()).expect("insert");
    d.insert(
        name("z\u{e9}"),
        Node::Symlink {
            target: SymlinkTarget::new(b"/nix/store/x".to_vec()).expect("target"),
        },
    )
    .expect("insert");
    d
}

fn big() -> &'static [u8] {
    static BIG: OnceLock<Vec<u8>> = OnceLock::new();
    BIG.get_or_init(|| noise("big", 140_000))
}

fn big_index() -> BlobIndex {
    BlobIndex::from_contents(big()).expect("index").1
}

/// The base of [`delta_value`] (also what `ekacas_delta` applies deltas
/// to).
pub fn delta_base() -> &'static [u8] {
    static BASE: OnceLock<Vec<u8>> = OnceLock::new();
    BASE.get_or_init(|| noise("delta-base", 20_000))
}

fn delta_value() -> Delta {
    let base = delta_base();
    let mut target = base.to_vec();
    target[5_000..5_040].copy_from_slice(&[0xa5; 40]);
    Delta::compute(base, &target, 3).expect("delta")
}

fn records() -> Vec<Vec<u8>> {
    let dir = sample_directory().encode();
    let small = b"hello hello hello hello hello hello hello".repeat(20);
    let index = big_index().encode();
    vec![
        prepare_record(ObjectKind::Chunk, Digest::of(b"x"), b"x").expect("record"),
        prepare_record(ObjectKind::Chunk, Digest::of(&small), &small).expect("record"),
        prepare_record(ObjectKind::Directory, Digest::of(&dir), &dir).expect("record"),
        prepare_record(
            ObjectKind::BlobIndex,
            BlobDigest::of(big()).digest(),
            &index,
        )
        .expect("record"),
    ]
    .into_iter()
    .map(|r| r.bytes)
    .collect()
}

fn key() -> SecretKey {
    SecretKey::from_seed("cache.example.org-1", &[9; 32])
}

/// A tree with a small file, a chunked big file, a symlink and a
/// subdirectory.
fn sample_tree() -> (Node, Vec<Directory>) {
    let mut sub = Directory::new();
    sub.insert(
        name("hello"),
        Node::File {
            digest: BlobDigest::of(b"hello\n"),
            size: 6,
            executable: true,
        },
    )
    .expect("insert");
    let mut root = Directory::new();
    root.insert(name("bin"), sub.as_node()).expect("insert");
    root.insert(
        name("big"),
        Node::File {
            digest: BlobDigest::of(big()),
            size: big().len() as u64,
            executable: false,
        },
    )
    .expect("insert");
    root.insert(
        name("link"),
        Node::Symlink {
            target: SymlinkTarget::new(b"bin/hello".to_vec()).expect("target"),
        },
    )
    .expect("insert");
    (root.as_node(), vec![root, sub])
}

fn statement() -> Statement {
    let store = "/nix/store";
    Statement {
        store_path: format!("{store}/{H}-hello-2.12"),
        nar_hash: *Digest::of(b"nar").as_bytes(),
        nar_size: 150_000,
        references: [
            format!("{store}/{H}-hello-2.12"),
            format!("{store}/{H}-glibc-2.40"),
        ]
        .into(),
        deriver: Some(format!("{store}/{H}-hello-2.12.drv")),
        ca: None,
        root: sample_tree().0,
    }
}

fn manifest() -> PathManifest {
    let st = statement();
    let k = key();
    let sig = k.sign(st.nix_fingerprint().as_bytes());
    let cas_sig = st.sign_cas(&k);
    let (root, dirs) = sample_tree();
    let tree = Tree::new(&root, dirs, [(BlobDigest::of(big()), big_index())]).expect("tree");
    let mut layout = Layout::new();
    let pack: Arc<str> = Arc::from(format!("cas/v1/p/{}.ekbp", Digest::of(b"p").to_hex()));
    let mut offset = 16;
    for c in big_index().chunks() {
        layout
            .insert(
                ObjectKind::Chunk,
                c.digest.digest(),
                Location {
                    pack: Arc::clone(&pack),
                    offset,
                    record_len: 100,
                },
            )
            .expect("location");
        offset += 100;
    }
    PathManifest {
        statement: st,
        sigs: [sig].into(),
        cas_sigs: [cas_sig].into(),
        tree,
        layout,
    }
}

fn manifests_v2() -> Vec<Vec<u8>> {
    let m = manifest();
    let base = BaseContent::of(&m.tree, &m.statement.root);
    vec![
        ManifestV2::full(&m)
            .expect("full")
            .encode_content()
            .expect("ekm.v2"),
        ManifestV2::based(&m, &format!("/nix/store/{H}-hello-2.11"), &base)
            .expect("based")
            .encode_content()
            .expect("ekm.v2"),
    ]
}

fn listing() -> Listing {
    Listing::new([
        "0c3x8gy6dj9wxb6bmdv5l8xak91vbmbr-sample-1.0.drv",
        "n5wkd9frr45pa74if5gpz9j7mifg27fh-sample-1.0",
    ])
    .expect("listing")
}
