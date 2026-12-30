//! Property-based fuzzing of the worker protocol's untrusted-input decoders
//! (Decision 13, `research/conformance-testing.md` §2.5): the bodies of
//! ekabuild's private operations (`ekabuild-cas-1`, `-cas-stream-1`,
//! `-cas-delta-1`, `-peer-1`, `-trees-1`, `-reserve-1`; `cas.rs`, `peer.rs`,
//! `trees.rs`), record streams, and whole worker sessions built from valid
//! requests and then mutated.
//!
//! 1. Arbitrary and mutated bytes never panic and either fail or decode.
//! 2. Values round-trip (encode then decode), and what decodes re-encodes
//!    to the input. A few decoders accept more than one spelling by design
//!    (a set given unsorted or with duplicates, any hash encoding, a lossy
//!    UTF-8 error message, any non-zero `full` flag of `InventoryDelta`);
//!    for those, decoding is checked to be idempotent instead.
//!
//! Cases default to a small count so the workspace gate stays fast; set
//! `PROPTEST_CASES` for a longer run.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::time::Duration;

use ekabuild_core::{Hash, HashAlgo, Signature, StorePath};
use ekabuild_wire::cas::{
    self, DeltaWant, InventoryDelta, ObjectKey, PathManifestBody, PushSummary, StreamItem,
};
use ekabuild_wire::daemon::{
    AddSignaturesRequest, AddTextToStoreRequest, OpHandler, QueryValidPathsRequest, Request,
    ServerConfig, ServerConnection, serve_connection,
};
use ekabuild_wire::peer::{
    FetchItem, FetchSource, FetchStatus, Grant, NodeInfo, OrchestratorShare, PeerFetchReport,
    PeerFetchRequest, PeerLoad, RefuseReason, ReserveAnswer, ReserveRequest, ReserveStatusReport,
    ReserveStatusRequest, ReserveToken, Sample, SampleDelta, SignedGrant, WatchEntry, WatchRequest,
};
use ekabuild_wire::primitives::write_u64;
use ekabuild_wire::trees::{self, TreeAddRequest, TreeAddResult};
use ekabuild_wire::version::FEATURE_REALISATION_WITH_PATH;
use ekabuild_wire::worker::WORKER_MAGIC_1;
use ekabuild_wire::{WireContext, WorkerVersion};
use ekacas::pack::{ObjectKind, PackBuilder, prepare_record};
use ekacas::{BlobDigest, Digest, DirectoryDigest, Node, SymlinkTarget};
use proptest::prelude::*;
use proptest::sample::Index;
use tokio::io::{AsyncReadExt, AsyncWriteExt, split};

/// `PROPTEST_CASES` if set, else `default`.
fn config(default: u32) -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default);
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

// ---------------------------------------------------------------------------
// Mutations
// ---------------------------------------------------------------------------

const INTERESTING: &[u64] = &[
    0,
    1,
    2,
    3,
    8,
    32,
    33,
    0x7f,
    0xff,
    0xffff,
    0x7fff_ffff,
    0xffff_ffff,
    0x1_0000_0000,
    1 << 40,
    i64::MAX as u64,
    u64::MAX - 7,
    u64::MAX,
];

#[derive(Debug, Clone)]
enum Mutation {
    Xor(Index, u8),
    Insert(Index, Vec<u8>),
    Remove(Index, usize),
    Truncate(Index),
    /// A little-endian `u64` written over 8 bytes (or fewer at the end).
    Word(Index, u64),
    Splice(Index, Index, usize),
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        3 => (any::<Index>(), 1u8..).prop_map(|(i, b)| Mutation::Xor(i, b)),
        1 => (any::<Index>(), prop::collection::vec(any::<u8>(), 1..16))
            .prop_map(|(i, b)| Mutation::Insert(i, b)),
        1 => (any::<Index>(), 1usize..48).prop_map(|(i, n)| Mutation::Remove(i, n)),
        1 => any::<Index>().prop_map(Mutation::Truncate),
        3 => (any::<Index>(), prop::sample::select(INTERESTING))
            .prop_map(|(i, v)| Mutation::Word(i, v)),
        1 => (any::<Index>(), any::<Index>(), 1usize..48)
            .prop_map(|(a, b, n)| Mutation::Splice(a, b, n)),
    ]
}

fn mutations() -> impl Strategy<Value = Vec<Mutation>> {
    prop::collection::vec(mutation(), 1..4)
}

fn mutate(seed: &[u8], ms: &[Mutation]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for m in ms {
        if v.is_empty() {
            if let Mutation::Insert(_, b) = m {
                v.extend_from_slice(b);
            }
            continue;
        }
        let len = v.len();
        match m {
            Mutation::Xor(i, b) => v[i.index(len)] ^= b,
            Mutation::Insert(i, b) => {
                let at = i.index(len + 1);
                v.splice(at..at, b.iter().copied());
            }
            Mutation::Remove(i, n) => {
                let at = i.index(len);
                v.drain(at..(at + n).min(len));
            }
            Mutation::Truncate(i) => v.truncate(i.index(len)),
            Mutation::Word(i, val) => {
                // Words are 8-byte aligned in these encodings.
                let at = i.index(len) & !7;
                let n = 8.min(len - at);
                v[at..at + n].copy_from_slice(&val.to_le_bytes()[..n]);
            }
            Mutation::Splice(a, b, n) => {
                let (from, to) = (a.index(len), b.index(len));
                let n = (*n).min(len - from).min(len - to);
                let src = v[from..from + n].to_vec();
                v[to..to + n].copy_from_slice(&src);
            }
        }
    }
    v
}

// ---------------------------------------------------------------------------
// Sample values
// ---------------------------------------------------------------------------

fn sp(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-{name}")).unwrap()
}

fn sig() -> Signature {
    let s = ekacas::SecretKey::from_seed("cache.example.org-1", &[3; 32]).sign(b"fp");
    Signature::parse(&s.to_string()).unwrap()
}

fn key(kind: u8, seed: &[u8]) -> ObjectKey {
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

fn fetch_request() -> PeerFetchRequest {
    PeerFetchRequest {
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
}

fn node_info() -> NodeInfo {
    NodeInfo {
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

fn tree_requests() -> Vec<TreeAddRequest> {
    vec![
        TreeAddRequest {
            name: "hello-1.0".into(),
            method: ekabuild_core::ContentAddressMethod::NixArchive,
            algo: HashAlgo::Sha256,
            root: Node::Directory {
                digest: DirectoryDigest::from_bytes([1; 32]),
                size: 3,
            },
            references: [sp("a")].into(),
        },
        TreeAddRequest {
            name: "file".into(),
            method: ekabuild_core::ContentAddressMethod::Flat,
            algo: HashAlgo::Sha1,
            root: Node::File {
                digest: BlobDigest::from_bytes([2; 32]),
                size: 10,
                executable: true,
            },
            references: BTreeSet::new(),
        },
        TreeAddRequest {
            name: "link".into(),
            method: ekabuild_core::ContentAddressMethod::Git,
            algo: HashAlgo::Sha256,
            root: Node::Symlink {
                target: SymlinkTarget::new(b"../x".to_vec()).unwrap(),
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
        TreeAddResult::Missing(vec![key(1, b"c"), key(2, b"d")]),
        TreeAddResult::Failed("no such object".into()),
    ]
}

fn pack_and_records() -> (Vec<u8>, Vec<Vec<u8>>) {
    let raw = b"chunk chunk chunk chunk chunk chunk chunk chunk".repeat(8);
    let recs = vec![
        prepare_record(ObjectKind::Chunk, Digest::of(b"c"), b"c").unwrap(),
        prepare_record(ObjectKind::Chunk, Digest::of(&raw), &raw).unwrap(),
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
    cas::encode_absent_entry(&mut out, &key(1, b"gone"));
    out
}

/// Every valid body, tagged with the decoder it is for.
fn seeds() -> Vec<(Body, Vec<u8>)> {
    let (pack, _) = pack_and_records();
    let mut v = vec![
        (
            Body::DeltaWants,
            cas::encode_delta_wants(&[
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
            ]),
        ),
        (
            Body::DeltaAnswers(3),
            cas::encode_delta_answers(&[None, Some(b"EKOB....".to_vec()), None]),
        ),
        (
            Body::Manifests,
            cas::encode_manifests(&[PathManifestBody {
                path: sp("a"),
                manifest: b"EKM1 manifest bytes".to_vec(),
                keys: vec![key(1, b"x"), key(2, b"y")],
            }]),
        ),
        (
            Body::Adopt,
            cas::encode_adopt(&[b"m1".to_vec(), Vec::new(), b"m3".to_vec()]),
        ),
        (
            Body::Adopted,
            cas::encode_adopted(&[(sp("a"), None), (sp("b"), Some("bad".into()))]),
        ),
        (Body::Inventory, watch_entry().inventory.encode()),
        (
            Body::PushSummary,
            PushSummary {
                received: 10,
                stored: 8,
                rejected: 1,
                commits: 2,
            }
            .encode(),
        ),
        (Body::Pack, pack),
        (Body::NodeInfo, node_info().encode()),
        (
            Body::PeerLoad,
            PeerLoad {
                slots_free: 1,
                slots_total: 4,
                psi_cpu: 120,
                ..PeerLoad::default()
            }
            .encode(),
        ),
        (
            Body::WatchRequest,
            WatchRequest {
                epoch: 1,
                seq: 2,
                samples: true,
                roots: false,
            }
            .encode(),
        ),
        (Body::WatchEntry(true), watch_entry().encode()),
        (Body::Grant, grant().grant.encode()),
        (Body::SignedGrant, grant().encode()),
        (Body::FetchRequest, fetch_request().encode()),
        (
            Body::FetchReport,
            PeerFetchReport {
                results: vec![
                    (sp("a"), FetchStatus::Done),
                    (sp("b"), FetchStatus::Unreachable("timeout".into())),
                    (sp("c"), FetchStatus::Rejected("bad sig".into())),
                ],
                bytes: 1 << 30,
                micros: 5,
                resumes: 1,
            }
            .encode(),
        ),
        (
            Body::ReserveToken,
            ReserveToken { epoch: 1, id: 2 }.encode(),
        ),
        (
            Body::ReserveRequest,
            ReserveRequest {
                system: "x86_64-linux".into(),
                features: vec!["kvm".into()],
                cpus: 4,
                memory: 1 << 30,
                est_ms: 60_000,
                orchestrator: "orch-1".into(),
                ttl_ms: 30_000,
            }
            .encode(),
        ),
        (
            Body::ReserveStatusRequest,
            ReserveStatusRequest {
                token: Some(ReserveToken { epoch: 1, id: 2 }),
                wait_ms: 100,
            }
            .encode(),
        ),
        (
            Body::ReserveStatusReport,
            ReserveStatusReport {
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
            .encode(),
        ),
        (Body::TreesAdd, trees::encode_add(&tree_requests()).unwrap()),
        (Body::TreesAdded(3), trees::encode_added(&tree_results())),
        (Body::Stream, record_stream()),
    ];
    for a in reserve_answers() {
        v.push((Body::ReserveAnswer, a.encode()));
    }
    v
}

#[derive(Debug, Clone, Copy)]
enum Body {
    DeltaWants,
    DeltaAnswers(usize),
    Manifests,
    Adopt,
    Adopted,
    Inventory,
    PushSummary,
    Pack,
    NodeInfo,
    PeerLoad,
    WatchRequest,
    WatchEntry(bool),
    Grant,
    SignedGrant,
    FetchRequest,
    FetchReport,
    ReserveToken,
    ReserveRequest,
    ReserveAnswer,
    ReserveStatusRequest,
    ReserveStatusReport,
    TreesAdd,
    TreesAdded(usize),
    Stream,
}

const ALL_BODIES: &[Body] = &[
    Body::DeltaWants,
    Body::DeltaAnswers(0),
    Body::DeltaAnswers(3),
    Body::Manifests,
    Body::Adopt,
    Body::Adopted,
    Body::Inventory,
    Body::PushSummary,
    Body::Pack,
    Body::NodeInfo,
    Body::PeerLoad,
    Body::WatchRequest,
    Body::WatchEntry(false),
    Body::WatchEntry(true),
    Body::Grant,
    Body::SignedGrant,
    Body::FetchRequest,
    Body::FetchReport,
    Body::ReserveToken,
    Body::ReserveRequest,
    Body::ReserveAnswer,
    Body::ReserveStatusRequest,
    Body::ReserveStatusReport,
    Body::TreesAdd,
    Body::TreesAdded(0),
    Body::TreesAdded(3),
    Body::Stream,
];

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

/// `decode(b)` either fails or re-encodes to exactly `b`.
macro_rules! canonical {
    ($b:expr, $decode:expr, $encode:expr) => {{
        if let Ok(v) = $decode($b) {
            prop_assert_eq!(&$encode(&v)[..], $b);
        }
    }};
}

/// `decode(b)` either fails or is a fixed point of `decode ∘ encode`.
macro_rules! idempotent {
    ($b:expr, $decode:expr, $encode:expr) => {{
        if let Ok(v) = $decode($b) {
            let again = $encode(&v);
            prop_assert_eq!($decode(&again[..]).ok(), Some(v));
        }
    }};
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Reads a record stream to its end or first error; every record read is
/// within the stream's bounds and re-encodes to the bytes consumed.
fn check_stream(b: &[u8]) -> Result<(), TestCaseError> {
    let items = runtime().block_on(async {
        let mut r = b;
        let mut items = Vec::new();
        while let Ok(Some(item)) = cas::read_item(&mut r).await {
            items.push(item);
        }
        (items, r.len())
    });
    let (items, rest) = items;
    let mut again = Vec::new();
    for item in &items {
        match item {
            StreamItem::Record(rec) => {
                prop_assert!(!rec.is_empty() && rec.len() as u64 <= cas::MAX_RECORD);
                cas::encode_record_entry(&mut again, rec);
                if let Some(k) = cas::record_key(rec) {
                    let _ = cas::verify_record(rec, &k);
                }
            }
            StreamItem::Absent(k) => cas::encode_absent_entry(&mut again, k),
        }
    }
    prop_assert!(again.len() + rest <= b.len());
    prop_assert_eq!(&again[..], &b[..again.len()]);
    Ok(())
}

fn check(body: Body, b: &[u8]) -> Result<(), TestCaseError> {
    match body {
        Body::DeltaWants => canonical!(b, cas::decode_delta_wants, |v: &Vec<DeltaWant>| {
            cas::encode_delta_wants(v)
        }),
        Body::DeltaAnswers(n) => {
            if let Ok(v) = cas::decode_delta_answers(b, n) {
                prop_assert_eq!(v.len(), n);
                let owned: Vec<Option<Vec<u8>>> = v.iter().map(|a| a.map(<[u8]>::to_vec)).collect();
                prop_assert_eq!(&cas::encode_delta_answers(&owned)[..], b);
            }
        }
        Body::Manifests => canonical!(b, cas::decode_manifests, |v: &Vec<PathManifestBody>| {
            cas::encode_manifests(v)
        }),
        Body::Adopt => canonical!(b, cas::decode_adopt, |v: &Vec<&[u8]>| {
            let owned: Vec<Vec<u8>> = v.iter().map(|m| m.to_vec()).collect();
            cas::encode_adopt(&owned)
        }),
        Body::Adopted => idempotent!(b, cas::decode_adopted, |v: &Vec<(
            StorePath,
            Option<String>
        )>| cas::encode_adopted(v)),
        Body::Inventory => idempotent!(b, InventoryDelta::decode, InventoryDelta::encode),
        Body::PushSummary => canonical!(b, PushSummary::decode, PushSummary::encode),
        Body::Pack => {
            if let Ok(recs) = cas::split_records(b) {
                prop_assert_eq!(recs.iter().map(|r| r.len()).sum::<usize>() + 16, b.len());
                for r in recs {
                    if let Some(k) = cas::record_key(r) {
                        let _ = cas::verify_record(r, &k);
                    }
                }
            }
        }
        Body::NodeInfo => canonical!(b, NodeInfo::decode, NodeInfo::encode),
        Body::PeerLoad => canonical!(b, PeerLoad::decode, PeerLoad::encode),
        Body::WatchRequest => canonical!(b, WatchRequest::decode, WatchRequest::encode),
        Body::WatchEntry(samples) => {
            idempotent!(b, |b| WatchEntry::decode(b, samples), WatchEntry::encode)
        }
        Body::Grant => canonical!(b, Grant::decode, Grant::encode),
        Body::SignedGrant => canonical!(b, SignedGrant::decode, SignedGrant::encode),
        Body::FetchRequest => {
            idempotent!(b, PeerFetchRequest::decode, PeerFetchRequest::encode)
        }
        Body::FetchReport => canonical!(b, PeerFetchReport::decode, PeerFetchReport::encode),
        Body::ReserveToken => canonical!(b, ReserveToken::decode, ReserveToken::encode),
        Body::ReserveRequest => canonical!(b, ReserveRequest::decode, ReserveRequest::encode),
        Body::ReserveAnswer => canonical!(b, ReserveAnswer::decode, ReserveAnswer::encode),
        Body::ReserveStatusRequest => canonical!(
            b,
            ReserveStatusRequest::decode,
            ReserveStatusRequest::encode
        ),
        Body::ReserveStatusReport => {
            canonical!(b, ReserveStatusReport::decode, ReserveStatusReport::encode)
        }
        Body::TreesAdd => idempotent!(b, trees::decode_add, |v: &Vec<TreeAddRequest>| {
            trees::encode_add(v).unwrap()
        }),
        Body::TreesAdded(n) => {
            if let Ok(v) = trees::decode_added(b, n) {
                prop_assert_eq!(v.len(), n);
                let again = trees::encode_added(&v);
                prop_assert_eq!(trees::decode_added(&again, n).ok(), Some(v));
            }
        }
        Body::Stream => check_stream(b)?,
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Whole sessions
// ---------------------------------------------------------------------------

struct Defaults;
impl OpHandler for Defaults {}

fn client_prefix(minor: u8) -> Vec<u8> {
    let mut v = Vec::new();
    write_u64(&mut v, WORKER_MAGIC_1).unwrap();
    write_u64(&mut v, 0x100 | u64::from(minor)).unwrap();
    if minor >= 38 {
        ekabuild_wire::primitives::write_strings(&mut v, [FEATURE_REALISATION_WITH_PATH]).unwrap();
    }
    write_u64(&mut v, 0).unwrap();
    write_u64(&mut v, 0).unwrap();
    v
}

fn valid_session(minor: u8) -> Vec<u8> {
    let ctx = WireContext::worker(
        WorkerVersion::new(1, minor).with_features([FEATURE_REALISATION_WITH_PATH]),
    );
    let mut v = client_prefix(minor);
    for req in [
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
        Request::QueryPathFromHashPart("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q".into()),
        Request::AddSignatures(AddSignaturesRequest {
            path: sp("a"),
            sigs: [sig()].into(),
        }),
        Request::QueryReferrers(sp("a")),
    ] {
        req.write(&ctx, &mut v).unwrap();
    }
    v
}

/// Runs a session on `input` against a handler with the default (mostly
/// unsupported) operations; it must end, without panicking, within a few
/// seconds.
fn session(input: Vec<u8>) {
    runtime().block_on(async move {
        let (c, s) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let (sr, sw) = split(s);
            let mut cfg = ServerConfig::new(true);
            cfg.limits.max_request = 1 << 20;
            let conn = ServerConnection::handshake(sr, sw, cfg).await?;
            serve_connection(conn, &mut Defaults).await
        });
        let (mut cr, mut cw) = split(c);
        let writer = tokio::spawn(async move {
            let _ = cw.write_all(&input).await;
            let _ = cw.shutdown().await;
        });
        let reader = tokio::spawn(async move {
            let mut out = Vec::new();
            let _ = cr.read_to_end(&mut out).await;
        });
        let _ = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("server hung")
            .expect("server panicked");
        tokio::time::timeout(Duration::from_secs(10), reader)
            .await
            .expect("reader hung")
            .unwrap();
        let _ = writer.await;
    });
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn arbitrary_bodies(i in any::<Index>(), b in prop::collection::vec(any::<u8>(), 0..256)) {
        check(ALL_BODIES[i.index(ALL_BODIES.len())], &b)?;
    }

    #[test]
    fn mutated_bodies(i in any::<Index>(), ms in mutations()) {
        let seeds = seeds();
        let (body, seed) = &seeds[i.index(seeds.len())];
        check(*body, &mutate(seed, &ms))?;
    }

    /// A body given to another operation's decoder.
    #[test]
    fn crossed_bodies(i in any::<Index>(), j in any::<Index>(), ms in mutations()) {
        let seeds = seeds();
        let seed = &seeds[i.index(seeds.len())].1;
        check(ALL_BODIES[j.index(ALL_BODIES.len())], &mutate(seed, &ms))?;
    }

    #[test]
    fn grants_and_fetches_round_trip(
        paths in prop::collection::vec("[a-z][a-z0-9.-]{0,12}", 0..5),
        expiry in any::<u64>(),
        addrs in prop::collection::vec("[ -~]{0,20}", 0..4),
        relay in prop::option::of("[ -~]{0,20}"),
    ) {
        let mut g = grant();
        g.grant.paths = paths.iter().map(|p| sp(p)).collect();
        g.grant.expiry = expiry;
        prop_assert_eq!(SignedGrant::decode(&g.encode()).unwrap(), g.clone());
        let mut f = fetch_request();
        f.grant = g;
        f.source.addrs = addrs;
        f.source.relay = relay;
        prop_assert_eq!(PeerFetchRequest::decode(&f.encode()).unwrap(), f);
    }

    #[test]
    fn delta_wants_round_trip(
        wants in prop::collection::vec((any::<[u8; 32]>(), any::<[u8; 32]>(), any::<u64>()), 0..20),
    ) {
        let wants: Vec<DeltaWant> = wants
            .into_iter()
            .map(|(base, target, budget)| DeltaWant { base, target, budget })
            .collect();
        prop_assert_eq!(cas::decode_delta_wants(&cas::encode_delta_wants(&wants)).unwrap(), wants);
    }
}

proptest! {
    #![proptest_config(config(32))]

    #[test]
    fn mutated_sessions(
        minor in prop::sample::select(vec![18u8, 21, 25, 30, 35, 37, 38]),
        ms in mutations(),
    ) {
        session(mutate(&valid_session(minor), &ms));
    }
}

#[test]
fn seeds_decode() {
    for (body, seed) in seeds() {
        let ok = match body {
            Body::DeltaWants => cas::decode_delta_wants(&seed).is_ok(),
            Body::DeltaAnswers(n) => cas::decode_delta_answers(&seed, n).is_ok(),
            Body::Manifests => cas::decode_manifests(&seed).is_ok(),
            Body::Adopt => cas::decode_adopt(&seed).is_ok(),
            Body::Adopted => cas::decode_adopted(&seed).is_ok(),
            Body::Inventory => InventoryDelta::decode(&seed).is_ok(),
            Body::PushSummary => PushSummary::decode(&seed).is_ok(),
            Body::Pack => cas::split_records(&seed).is_ok(),
            Body::NodeInfo => NodeInfo::decode(&seed).is_ok(),
            Body::PeerLoad => PeerLoad::decode(&seed).is_ok(),
            Body::WatchRequest => WatchRequest::decode(&seed).is_ok(),
            Body::WatchEntry(s) => WatchEntry::decode(&seed, s).is_ok(),
            Body::Grant => Grant::decode(&seed).is_ok(),
            Body::SignedGrant => SignedGrant::decode(&seed).is_ok(),
            Body::FetchRequest => PeerFetchRequest::decode(&seed).is_ok(),
            Body::FetchReport => PeerFetchReport::decode(&seed).is_ok(),
            Body::ReserveToken => ReserveToken::decode(&seed).is_ok(),
            Body::ReserveRequest => ReserveRequest::decode(&seed).is_ok(),
            Body::ReserveAnswer => ReserveAnswer::decode(&seed).is_ok(),
            Body::ReserveStatusRequest => ReserveStatusRequest::decode(&seed).is_ok(),
            Body::ReserveStatusReport => ReserveStatusReport::decode(&seed).is_ok(),
            Body::TreesAdd => trees::decode_add(&seed).is_ok(),
            Body::TreesAdded(n) => trees::decode_added(&seed, n).is_ok(),
            Body::Stream => true,
        };
        assert!(ok, "{body:?} seed does not decode");
        check(body, &seed).unwrap();
    }
    assert_eq!(
        fetch_request(),
        PeerFetchRequest::decode(&fetch_request().encode()).unwrap()
    );
    let (pack, recs) = pack_and_records();
    assert_eq!(cas::split_records(&pack).unwrap().len(), recs.len());
    for r in &recs {
        cas::verify_record(r, &cas::record_key(r).unwrap()).unwrap();
    }
    session(valid_session(38));
}
