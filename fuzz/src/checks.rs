//! One check per fuzz target. Each takes the fuzzer's bytes, runs the
//! decoder and asserts its properties; a failed assertion (or any panic in
//! the decoder) is a finding.

use std::fs::File;
use std::io::{Cursor, Read};
use std::os::fd::AsFd;
use std::sync::OnceLock;
use std::time::Duration;

use ekabuild_core::derivation::{DerivationOutput, ExperimentalFeatures, InputNode};
use ekabuild_core::{Hash, HashAlgo, StoreDir};
use ekabuild_nar::{Event, NarHasher, NarReader, copy_nar, dump_path};
use ekabuild_store::testutil::TestDir;
use ekabuild_store::{Store, StoreConfig};
use ekabuild_subst::NarInfo;
use ekabuild_wire::WireContext;
use ekabuild_wire::WorkerVersion;
use ekabuild_wire::aio::ReadLimits;
use ekabuild_wire::cas::{
    self, DeltaWant, InventoryDelta, PathManifestBody, PushSummary, StageResult, StreamItem,
    SyncItem, SyncRequest,
};
use ekabuild_wire::daemon::{OpHandler, Request, Response, ServerConfig, ServerConnection};
use ekabuild_wire::peer::{
    Grant, NodeInfo, PeerFetchReport, PeerFetchRequest, PeerLoad, ReserveAnswer, ReserveRequest,
    ReserveStatusReport, ReserveStatusRequest, ReserveToken, SignedGrant, WatchEntry, WatchRequest,
};
use ekabuild_wire::trees::{self, TreeAddRequest};
use ekabuild_wire::version::{
    FEATURE_ADD_TEMP_ROOTS, FEATURE_QUERY_PATH_INFOS, FEATURE_REALISATION_WITH_PATH,
    FEATURE_SUBMIT_OUTPUT,
};
use ekabuild_wire::worker::Op;
use ekacas::delta::{self, Delta};
use ekacas::fingerprint::{cas_root, parse_cas_root};
use ekacas::pack::{self, ObjectKind, PackBuilder, PackRecords};
use ekacas::{BlobDigest, BlobIndex, Digest, Directory, Listing, ManifestV2, PathManifest};
use sha2::Digest as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt, split};

use crate::runtime;

// ---------------------------------------------------------------------------
// NAR
// ---------------------------------------------------------------------------

/// Walks the events, reading `partial` bytes of each file's contents (the
/// rest is skipped by the parser). Returns the bytes consumed.
fn walk(data: &[u8], partial: usize) -> Option<u64> {
    let mut r = NarReader::new(Cursor::new(data));
    let mut buf = vec![0u8; partial];
    loop {
        match r.next_event() {
            Ok(Some(Event::File { size, .. })) => {
                let mut c = r.contents();
                assert_eq!(c.remaining(), size);
                let want = partial.min(usize::try_from(size).unwrap_or(usize::MAX));
                if c.read_exact(&mut buf[..want]).is_err() {
                    return None;
                }
            }
            Ok(Some(Event::Entry { name })) => {
                assert!(!name.is_empty() && name.len() <= 255);
                assert!(!name.contains(&b'/') && !name.contains(&0));
                assert!(name != b"." && name != b"..");
            }
            Ok(Some(Event::Symlink { target })) => {
                assert!(!target.is_empty() && target.len() <= 4095 && !target.contains(&0));
            }
            Ok(Some(_)) => {}
            Ok(None) => return Some(r.into_inner().position()),
            Err(_) => return None,
        }
    }
}

/// The parser accepts only canonical NARs: what it accepts re-serialises
/// to the bytes consumed; a hand walk and the hasher agree.
pub fn nar_parse(data: &[u8]) {
    let copied = copy_nar(data, Vec::new());
    for partial in [0, 5] {
        let walked = walk(data, partial);
        match &copied {
            Ok(out) => {
                assert_eq!(&out[..], &data[..out.len()]);
                assert_eq!(walked, Some(out.len() as u64));
            }
            Err(_) => assert_eq!(walked, None),
        }
    }
    if let Ok(out) = &copied {
        let mut h = NarReader::new(NarHasher::new(data));
        while h.next_event().expect("hasher walk").is_some() {}
        assert_eq!(h.into_inner().size(), out.len() as u64);
    }
}

/// Restore agrees with the parser, creates nothing but its entry, and the
/// restored tree dumps back to the NAR.
pub fn nar_restore(data: &[u8]) {
    let tmp = TestDir::new().expect("tempdir");
    let parent = File::open(tmp.path()).expect("open tempdir");
    let restored = ekabuild_build::register::restore_nar(data, parent.as_fd(), b"x");
    let parsed = copy_nar(data, Vec::new());
    let entries: Vec<_> = std::fs::read_dir(tmp.path())
        .expect("read tempdir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert!(
        entries.is_empty() || entries == ["x"],
        "restore created {entries:?}"
    );
    match (restored, parsed) {
        (Ok(()), Ok(canonical)) => {
            assert_eq!(&canonical[..], &data[..canonical.len()]);
            let dumped = dump_path(&tmp.path().join("x"), Vec::new()).expect("dump");
            assert_eq!(dumped, canonical);
        }
        (Err(_), Err(_)) => {}
        (r, p) => panic!("restore {:?} but parse {:?}", r.is_ok(), p.is_ok()),
    }
}

/// One store for the whole run, under `$TMPDIR/ekabuild-fuzz-ingest-<pid>`;
/// directories of earlier runs (dead pids) are removed at start.
fn ingest_store() -> &'static Store {
    static STORE: OnceLock<Store> = OnceLock::new();
    STORE.get_or_init(|| {
        let tmp = std::env::temp_dir();
        if let Ok(rd) = std::fs::read_dir(&tmp) {
            for e in rd.flatten() {
                let name = e.file_name();
                let Some(pid) = name
                    .to_str()
                    .and_then(|n| n.strip_prefix("ekabuild-fuzz-ingest-"))
                else {
                    continue;
                };
                if !std::path::Path::new("/proc").join(pid).exists() {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
        let dir = tmp.join(format!("ekabuild-fuzz-ingest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Store::open(
            dir.join("state"),
            StoreConfig::isolated().with_pack_target_size(1 << 20),
        )
        .expect("open the ingest store")
    })
}

/// Ingestion agrees with the parser; its narHash and narSize are those of
/// the bytes consumed. Nothing is registered.
pub fn nar_ingest(data: &[u8]) {
    let store = ingest_store();
    let parsed = copy_nar(data, Vec::new());
    match (store.ingest_nar(data, None), parsed) {
        (Ok(ing), Ok(canonical)) => {
            assert_eq!(&canonical[..], &data[..canonical.len()]);
            let want = Hash::from_digest(HashAlgo::Sha256, &sha2::Sha256::digest(&canonical))
                .expect("sha256");
            assert_eq!(&ing.nar().hash, &want);
            assert_eq!(ing.nar().size, canonical.len() as u64);
        }
        (Err(_), Err(_)) => {}
        (i, p) => panic!("ingest {:?} but parse {:?}", i.is_ok(), p.is_ok()),
    }
}

// ---------------------------------------------------------------------------
// Derivations, narinfo
// ---------------------------------------------------------------------------

/// Whether a dynamic output name holds a character the ATerm string syntax
/// escapes (printed verbatim as upstream, concern 276).
fn escaped_dynamic_name(node: &InputNode) -> bool {
    node.dynamic_outputs.iter().any(|(name, child)| {
        name.bytes()
            .any(|b| matches!(b, b'"' | b'\\' | b'\n' | b'\r' | b'\t'))
            || escaped_dynamic_name(child)
    })
}

/// What parses prints back to the input (fixed outputs: a fixed point).
pub fn derivation(b: &[u8]) {
    use ekabuild_core::derivation::aterm;
    let dir = StoreDir::default();
    for windows in [false, true] {
        let Ok(drv) = aterm::parse(&dir, b, "foo", ExperimentalFeatures::ALL, windows) else {
            continue;
        };
        let printed = aterm::unparse(&drv, &dir, windows).expect("unparse");
        let _ = drv.store_path(&dir);
        let _ = ekabuild_core::derivation::json::to_json(&drv);
        if drv.inputs.drvs.values().any(escaped_dynamic_name) {
            continue;
        }
        let fixed = drv
            .outputs
            .values()
            .any(|o| matches!(o, DerivationOutput::CaFixed { .. }));
        if !fixed {
            assert_eq!(&printed[..], b);
        }
        let again = aterm::parse(&dir, &printed, "foo", ExperimentalFeatures::ALL, windows)
            .expect("printed derivation parses");
        assert_eq!(again, drv);
    }
}

/// Whatever parses is a fixed point of print-then-parse (minus the
/// unknown fields), and printing is stable.
pub fn narinfo(b: &[u8]) {
    let Ok(s) = std::str::from_utf8(b) else {
        return;
    };
    let dir = StoreDir::default();
    if let Ok(mut n) = NarInfo::parse(&dir, s, "fuzz.narinfo") {
        let _ = n.to_path_info();
        n.extra.clear();
        let printed = n.to_string(&dir);
        let again = NarInfo::parse(&dir, &printed, "printed.narinfo");
        assert_eq!(again.as_ref().ok(), Some(&n), "printed:\n{printed}");
        assert_eq!(again.expect("parsed").to_string(&dir), printed);
    }
}

// ---------------------------------------------------------------------------
// Worker protocol
// ---------------------------------------------------------------------------

/// The context of `data[0]`: protocol 1.(18 + n % 21), with features by
/// bit.
fn context(sel: u8) -> WireContext {
    let minor = 18 + sel % 21;
    let mut features = Vec::new();
    if sel & 0x20 != 0 {
        features.push(FEATURE_REALISATION_WITH_PATH);
    }
    if sel & 0x40 != 0 {
        features.extend([FEATURE_ADD_TEMP_ROOTS, FEATURE_QUERY_PATH_INFOS]);
    }
    if sel & 0x80 != 0 {
        features.push(FEATURE_SUBMIT_OUTPUT);
    }
    WireContext::worker(WorkerVersion::new(1, minor).with_features(features))
}

/// `data[0]`: version and features; `data[1]`: the op (of [`Op::ALL`]);
/// the rest: its arguments as the daemon reads them, and as a client reads
/// a response. What decodes is a fixed point of encode-decode.
pub fn worker_request(data: &[u8]) {
    let [sel, op, rest @ ..] = data else {
        return;
    };
    let ctx = context(*sel);
    let op = Op::ALL[usize::from(*op) % Op::ALL.len()];
    let limits = ReadLimits {
        max_string: 1 << 16,
        max_total: 1 << 20,
    };
    let req = runtime().block_on(async {
        let mut r = rest;
        Request::read(op, &ctx, &mut r, limits).await
    });
    if let Ok(req) = req {
        let mut out = Vec::new();
        if req.write(&ctx, &mut out).is_ok() {
            // `write` includes the opcode.
            let again = runtime().block_on(async {
                let mut r = &out[..];
                let n = ekabuild_wire::aio::read_u64(&mut r).await.expect("opcode");
                assert_eq!(n, op as u64);
                Request::read(op, &ctx, &mut r, limits).await
            });
            assert_eq!(again.ok(), Some(req));
        }
    }
    let mut r = rest;
    if let Ok(res) = Response::decode(op, &ctx, &mut r) {
        let mut out = Vec::new();
        if res.encode(&ctx, &mut out).is_ok() {
            let again = Response::decode(op, &ctx, &mut &out[..]);
            assert_eq!(again.ok(), Some(res));
        }
    }
}

struct Defaults;
impl OpHandler for Defaults {}

/// A whole session (client bytes, from the magic on) against handlers
/// with the default (mostly unsupported) operations: it ends, without a
/// panic, within a few seconds.
pub fn worker_session(input: &[u8]) {
    let input = input.to_vec();
    runtime().block_on(async move {
        let (c, s) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let (sr, sw) = split(s);
            let mut cfg = ServerConfig::new(true);
            cfg.limits.max_request = 1 << 20;
            let conn = ServerConnection::handshake(sr, sw, cfg).await?;
            ekabuild_wire::daemon::serve_connection(conn, &mut Defaults).await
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
            .expect("reader task");
        let _ = writer.await;
    });
}

// ---------------------------------------------------------------------------
// Private operations
// ---------------------------------------------------------------------------

/// The private-op bodies, selected by the first byte (index into
/// [`BODIES`]).
#[derive(Debug, Clone, Copy)]
pub enum Body {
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
}

/// Every body decoder (the selector byte is an index, mod the length).
pub const BODIES: &[Body] = &[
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
];

/// `decode(b)` either fails or re-encodes to exactly `b`.
macro_rules! canonical {
    ($b:expr, $decode:expr, $encode:expr) => {{
        if let Ok(v) = $decode($b) {
            assert_eq!(&$encode(&v)[..], $b);
        }
    }};
}

/// `decode(b)` either fails or is a fixed point of `decode ∘ encode`.
macro_rules! idempotent {
    ($b:expr, $decode:expr, $encode:expr) => {{
        if let Ok(v) = $decode($b) {
            let again = $encode(&v);
            assert_eq!($decode(&again[..]).ok(), Some(v));
        }
    }};
}

/// `data[0]` selects the body decoder ([`BODIES`]); the rest is the body.
pub fn private_ops(data: &[u8]) {
    let [sel, b @ ..] = data else {
        return;
    };
    match BODIES[usize::from(*sel) % BODIES.len()] {
        Body::DeltaWants => canonical!(b, cas::decode_delta_wants, |v: &Vec<DeltaWant>| {
            cas::encode_delta_wants(v)
        }),
        Body::DeltaAnswers(n) => {
            if let Ok(v) = cas::decode_delta_answers(b, n) {
                assert_eq!(v.len(), n);
                let owned: Vec<Option<Vec<u8>>> = v.iter().map(|a| a.map(<[u8]>::to_vec)).collect();
                assert_eq!(&cas::encode_delta_answers(&owned)[..], b);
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
            ekabuild_core::StorePath,
            Option<String>
        )>| cas::encode_adopted(v)),
        Body::Inventory => idempotent!(b, InventoryDelta::decode, InventoryDelta::encode),
        Body::PushSummary => canonical!(b, PushSummary::decode, PushSummary::encode),
        Body::Pack => {
            if let Ok(recs) = cas::split_records(b) {
                assert_eq!(recs.iter().map(|r| r.len()).sum::<usize>() + 16, b.len());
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
        Body::FetchRequest => idempotent!(b, PeerFetchRequest::decode, PeerFetchRequest::encode),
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
            trees::encode_add(v).expect("encode_add")
        }),
        Body::TreesAdded(n) => {
            if let Ok(v) = trees::decode_added(b, n) {
                assert_eq!(v.len(), n);
                let again = trees::encode_added(&v);
                assert_eq!(trees::decode_added(&again, n).ok(), Some(v));
            }
        }
    }
}

/// A record stream read to its end or first error: every record is within
/// bounds and re-encodes to the bytes consumed.
pub fn cas_record_stream(b: &[u8]) {
    let (items, rest) = runtime().block_on(async {
        let mut r = b;
        let mut items = Vec::new();
        while let Ok(Some(item)) = cas::read_item(&mut r).await {
            items.push(item);
        }
        (items, r.len())
    });
    let mut again = Vec::new();
    for item in &items {
        match item {
            StreamItem::Record(rec) => {
                assert!(!rec.is_empty() && rec.len() as u64 <= cas::MAX_RECORD);
                cas::encode_record_entry(&mut again, rec);
                if let Some(k) = cas::record_key(rec) {
                    let _ = cas::verify_record(rec, &k);
                }
            }
            StreamItem::Absent(k) => cas::encode_absent_entry(&mut again, k),
        }
    }
    assert!(again.len() + rest <= b.len());
    assert_eq!(&again[..], &b[..again.len()]);
}

// ---------------------------------------------------------------------------
// CasSync / CasStage (`ekabuild-cas-sync-1`)
// ---------------------------------------------------------------------------

/// `SyncRequest::decode` is canonical, and the pre-`STDERR_LAST` check
/// (`check_stream_request`) agrees with it.
pub fn sync_request(b: &[u8]) {
    let decoded = SyncRequest::decode(b);
    assert_eq!(
        cas::check_stream_request(Op::CasSync, b).is_ok(),
        decoded.is_ok()
    );
    if let Ok(req) = decoded {
        assert_eq!(req.encode(), b);
    }
}

/// A sync stream (the `CasSync` response, the `CasStage` body) read to
/// its end or first error, as `sync_paths` and `receive_stage` read it:
/// each entry re-encodes to the bytes consumed; records, deltas and
/// manifests go through their own decoders as the receivers use them.
pub fn sync_stream(b: &[u8]) {
    let (items, rest) = runtime().block_on(async {
        let mut r = b;
        let mut items = Vec::new();
        while let Ok(Some(item)) = cas::read_sync_item(&mut r).await {
            items.push(item);
        }
        (items, r.len())
    });
    let mut again = Vec::new();
    for item in &items {
        cas::encode_sync_item(&mut again, item);
        match item {
            SyncItem::Record(rec) => {
                assert!(!rec.is_empty() && rec.len() as u64 <= cas::MAX_RECORD);
                if let Some(k) = cas::record_key(rec) {
                    let _ = cas::verify_record(rec, &k);
                }
            }
            SyncItem::Delta(rec) => {
                if let Ok((d, key, _)) = delta::parse_record(rec) {
                    assert_eq!(key, d.digest());
                }
            }
            SyncItem::Manifest { manifest, .. } => {
                if let Ok(m) = ManifestV2::decode(manifest) {
                    let _ = m.validate();
                    let _ = m.chunk_list();
                    let _ = m.into_manifest();
                }
            }
            SyncItem::Absent(_)
            | SyncItem::Unavailable(_)
            | SyncItem::PathDone(_)
            | SyncItem::Trailer(_) => {}
        }
    }
    assert!(again.len() + rest <= b.len());
    assert_eq!(&again[..], &b[..again.len()]);
}

/// `decode_stage_results` is a fixed point of encode-decode (a refusal's
/// message is decoded lossily), canonical when every message is UTF-8.
pub fn stage_results(b: &[u8]) {
    if let Ok(v) = cas::decode_stage_results(b) {
        let again = cas::encode_stage_results(&v);
        assert_eq!(cas::decode_stage_results(&again).ok().as_ref(), Some(&v));
        let lossless = v
            .iter()
            .all(|(_, r)| !matches!(r, StageResult::Refused(s) if s.contains('\u{fffd}')));
        if lossless {
            assert_eq!(again, b);
        }
    }
}

// ---------------------------------------------------------------------------
// ekacas formats
// ---------------------------------------------------------------------------

pub fn ekacas_directory(b: &[u8]) {
    if let Ok(d) = Directory::decode(b) {
        assert_eq!(d.encode(), b);
        assert_eq!(d.encoded_len(), b.len());
    }
}

pub fn ekacas_blob_index(b: &[u8]) {
    if let Ok(i) = BlobIndex::decode(b) {
        assert_eq!(i.encode(), b);
        assert_eq!(BlobIndex::new(i.chunks().to_vec()).expect("re-index"), i);
    }
}

/// A record decodes only if it is canonical; a `delta.v1` record too.
pub fn ekacas_record(b: &[u8]) {
    let _ = pack::parse_header(b);
    if let Ok((h, n, raw)) = pack::parse_record_raw(b) {
        assert!(n <= b.len());
        assert_eq!(n as u64, h.record_len());
        assert_eq!(raw.len(), h.raw_len as usize);
        match h.kind {
            ObjectKind::Chunk | ObjectKind::Directory => assert_eq!(Digest::of(&raw), h.digest),
            ObjectKind::BlobIndex => {
                assert_eq!(Some(Digest::of(&raw)), h.check);
                assert!(BlobIndex::decode(&raw).is_ok());
            }
        }
        if h.codec == pack::Codec::Raw {
            let again = pack::encode_record(h.kind, h.digest, h.codec, h.raw_len, &raw, h.check)
                .expect("encode_record");
            assert_eq!(&again.bytes[..], &b[..n]);
        }
    }
    if let Ok((d, key, n)) = delta::parse_record(b) {
        assert_eq!(key, d.digest());
        assert_eq!(&d.record().bytes[..], &b[..n]);
    }
}

pub fn ekacas_pack(b: &[u8]) {
    let _ = pack::parse_pack_header(b);
    if let Ok((records, _)) = PackRecords::new(b) {
        let mut end = pack::PACK_HEADER_LEN;
        let mut ok = true;
        for r in records {
            match r {
                Ok(r) => {
                    assert_eq!(r.offset, end);
                    end += r.bytes.len() as u64;
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            assert_eq!(end, b.len() as u64);
        }
    }
    if let Ok(ds) = delta::parse_delta_pack(b) {
        let mut pb = PackBuilder::published();
        for (d, off, len) in &ds {
            assert_eq!(pb.push(&d.record()), *off);
            assert_eq!(d.record().bytes.len(), *len as usize);
        }
        assert_eq!(pb.finish(), b);
    }
}

pub fn ekacas_delta(b: &[u8]) {
    if let Ok(d) = Delta::decode(b) {
        assert_eq!(d.encode(), b);
        assert_eq!(d.encoded_len(), b.len());
        let base = crate::seeds::delta_base();
        if d.base_size() == base.len() as u64
            && let Ok(t) = d.apply(base)
        {
            assert_eq!(BlobDigest::of(&t), d.target());
        }
    }
}

pub fn ekacas_manifest_v1(b: &[u8]) {
    if let Ok(m) = PathManifest::decode_content(b) {
        assert_eq!(m.encode_content().expect("encode"), b);
        assert!(m.validate().is_ok());
    }
}

pub fn ekacas_manifest_v2(b: &[u8]) {
    if let Ok(m) = ManifestV2::decode_content(b) {
        assert_eq!(m.encode_content().expect("encode"), b);
        assert!(m.validate().is_ok());
        let _ = m.chunk_list();
        let _ = m.into_manifest();
    }
}

pub fn ekacas_listing(b: &[u8]) {
    if let Ok(l) = Listing::decode_content(b) {
        assert_eq!(l.encode_content().expect("encode"), b);
    }
}

/// Whole files: one zstd frame around the content. The compressed bytes
/// are not canonical, the content is.
pub fn ekacas_files(b: &[u8]) {
    if let Ok(m) = PathManifest::decode(b) {
        let c = m.encode_content().expect("encode");
        assert_eq!(
            PathManifest::decode(&m.encode().expect("encode")).ok(),
            Some(m)
        );
        ekacas_manifest_v1(&c);
    }
    if let Ok(m) = ManifestV2::decode(b) {
        assert_eq!(
            ManifestV2::decode(&m.encode().expect("encode")).ok(),
            Some(m)
        );
    }
    if let Ok(l) = Listing::decode(b) {
        assert_eq!(Listing::decode(&l.encode().expect("encode")).ok(), Some(l));
    }
}

pub fn ekacas_cas_root(b: &[u8]) {
    let Ok(s) = std::str::from_utf8(b) else {
        return;
    };
    if let Ok(n) = parse_cas_root(s) {
        assert_eq!(cas_root(&n), s);
    }
}

/// A `CASSig` line (`<key>:<base64>`), then optionally a public key after a
/// newline: the signature's display form parses back to it; verifying never
/// panics.
pub fn ekacas_cas_sig(b: &[u8]) {
    let Ok(s) = std::str::from_utf8(b) else {
        return;
    };
    let (sig, key) = s.split_once('\n').unwrap_or((s, ""));
    let parsed = ekacas::Signature::parse(sig);
    if let Ok(sig) = &parsed {
        let shown = sig.to_string();
        assert_eq!(ekacas::Signature::parse(&shown).ok().as_ref(), Some(sig));
    }
    if let Ok(key) = ekacas::PublicKey::parse(key) {
        assert_eq!(
            ekacas::PublicKey::parse(&key.to_string_repr())
                .ok()
                .as_ref(),
            Some(&key)
        );
        if let Ok(sig) = &parsed {
            let _ = key.verify(b"ekacas-1;fuzz", sig);
        }
    }
}

// ---------------------------------------------------------------------------
// Structured: CasSync values from `arbitrary`
// ---------------------------------------------------------------------------

/// A store path from arbitrary bytes: a fixed-alphabet hash part and a
/// short name of valid characters.
fn arb_path(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<ekabuild_core::StorePath> {
    const HASH: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";
    const NAME: &[u8] = b"abcxyz0123456789+-._?=";
    let mut s = String::with_capacity(48);
    for _ in 0..32 {
        s.push(char::from(*u.choose(HASH)?));
    }
    s.push('-');
    // A leading letter or digit: never "." or ".." as the first component.
    s.push(char::from(*u.choose(&NAME[..12])?));
    let n = u.int_in_range(0..=11)?;
    for _ in 0..n {
        s.push(char::from(*u.choose(NAME)?));
    }
    Ok(ekabuild_core::StorePath::from_base_name(&s).unwrap_or_else(|e| panic!("{s}: {e}")))
}

fn arb_vec<T>(
    u: &mut arbitrary::Unstructured<'_>,
    max: usize,
    mut f: impl FnMut(&mut arbitrary::Unstructured<'_>) -> arbitrary::Result<T>,
) -> arbitrary::Result<Vec<T>> {
    let n = u.int_in_range(0..=max)?;
    (0..n).map(|_| f(u)).collect()
}

fn arb_item(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<SyncItem> {
    use arbitrary::Arbitrary;
    let nonempty = |u: &mut arbitrary::Unstructured<'_>| -> arbitrary::Result<Vec<u8>> {
        let mut v = Vec::<u8>::arbitrary(u)?;
        if v.is_empty() {
            v.push(0);
        }
        Ok(v)
    };
    Ok(match u.int_in_range(0..=6)? {
        0 => SyncItem::Record(nonempty(u)?),
        1 => SyncItem::Absent(<[u8; 33]>::arbitrary(u)?),
        2 => SyncItem::Manifest {
            path: arb_path(u)?,
            manifest: Vec::arbitrary(u)?,
        },
        3 => SyncItem::Unavailable(arb_path(u)?),
        4 => SyncItem::Delta(nonempty(u)?),
        5 => SyncItem::PathDone(arb_path(u)?),
        _ => SyncItem::Trailer(cas::SyncTrailer {
            paths: u64::arbitrary(u)?,
            based: u64::arbitrary(u)?,
            objects: u64::arbitrary(u)?,
            object_bytes: u64::arbitrary(u)?,
            deltas: u64::arbitrary(u)?,
            delta_bytes: u64::arbitrary(u)?,
            skipped: u64::arbitrary(u)?,
        }),
    })
}

type SyncValues = (
    SyncRequest,
    Vec<SyncItem>,
    Vec<(ekabuild_core::StorePath, StageResult)>,
);

fn sync_values(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<SyncValues> {
    use arbitrary::Arbitrary;
    let req = SyncRequest {
        want: arb_vec(u, 8, arb_path)?,
        have: arb_vec(u, 8, |u| Ok((arb_path(u)?, <[u8; 32]>::arbitrary(u)?)))?,
        deltas: bool::arbitrary(u)?,
        budget: u64::arbitrary(u)?,
    };
    let items = arb_vec(u, 8, arb_item)?;
    let results = arb_vec(u, 8, |u| {
        let r = match u.int_in_range(0..=3)? {
            0 => StageResult::Adopted,
            1 => StageResult::Refused(String::arbitrary(u)?),
            2 => StageResult::Missing(arb_vec(
                u,
                4,
                #[allow(clippy::redundant_closure)]
                |u| <[u8; 33]>::arbitrary(u),
            )?),
            _ => StageResult::NoTree,
        };
        Ok((arb_path(u)?, r))
    })?;
    Ok((req, items, results))
}

/// Values built from the fuzzer's bytes round-trip through the CasSync
/// codecs exactly; a stream written by `FramedWriter`-style entries reads
/// back item by item.
pub fn sync_roundtrip(data: &[u8]) {
    let mut u = arbitrary::Unstructured::new(data);
    let Ok((req, items, results)) = sync_values(&mut u) else {
        return;
    };
    let enc = req.encode();
    assert_eq!(SyncRequest::decode(&enc).ok().as_ref(), Some(&req));
    assert!(cas::check_stream_request(Op::CasSync, &enc).is_ok());

    let mut stream = Vec::new();
    for i in &items {
        cas::encode_sync_item(&mut stream, i);
    }
    let back = runtime().block_on(async {
        let mut r = &stream[..];
        let mut out = Vec::new();
        while let Some(i) = cas::read_sync_item(&mut r).await.expect("read_sync_item") {
            out.push(i);
        }
        out
    });
    assert_eq!(back, items);

    let enc = cas::encode_stage_results(&results);
    assert_eq!(
        cas::decode_stage_results(&enc).ok().as_ref(),
        Some(&results)
    );
}
