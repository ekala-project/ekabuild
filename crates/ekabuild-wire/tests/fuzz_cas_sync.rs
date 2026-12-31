//! Property-based fuzzing of the single-round-trip CAS sync codecs
//! (`ekabuild-cas-sync-1`, `research/cas/single-round-trip-sync.md`;
//! Decision 42 (a)): the `CasSync` request ([`SyncRequest`]), the sync
//! stream that is both the `CasSync` response and the `CasStage` body
//! ([`read_sync_item`], read by `client::sync` and by ekabuildd's
//! `cas_sync::receive_stage`), and the `CasStage` response
//! ([`decode_stage_results`]). The `fuzz/` workspace has coverage-guided
//! targets for the same decoders (`sync_request`, `sync_stream`,
//! `stage_results`, `sync_roundtrip`).
//!
//! 1. Arbitrary and mutated bytes never panic and either fail or decode.
//! 2. Values round-trip. `SyncRequest` and the stream entries are
//!    canonical: what decodes re-encodes to the bytes consumed. A refusal
//!    message of `StageResult` is decoded lossily, so stage results are
//!    checked for idempotence instead (and for exactness when UTF-8).
//! 3. The pre-`STDERR_LAST` check of a `CasSync` body agrees with its
//!    decoder.
//!
//! Cases default to a small count; set `PROPTEST_CASES` for a longer run.

#![allow(clippy::unwrap_used)]

use ekabuild_core::{StorePath, nix32};
use ekabuild_wire::cas::{
    self, MAX_RECORD, MAX_SYNC_HINTS, MAX_SYNC_WANT, ObjectKey, StageResult, SyncItem, SyncRequest,
    SyncTrailer, decode_stage_results, encode_stage_results, encode_sync_item, read_sync_item,
};
use ekabuild_wire::worker::Op;
use proptest::prelude::*;
use proptest::sample::Index;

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
// Values
// ---------------------------------------------------------------------------

fn store_path() -> impl Strategy<Value = StorePath> {
    (any::<[u8; 20]>(), "[a-zA-Z0-9+_?=-][a-zA-Z0-9.+_?=-]{0,15}").prop_map(|(h, n)| {
        StorePath::from_base_name(&format!("{}-{n}", nix32::encode(&h))).unwrap()
    })
}

fn object_key() -> impl Strategy<Value = ObjectKey> {
    (0u8..4, any::<[u8; 32]>()).prop_map(|(kind, d)| {
        let mut k = [0u8; 33];
        k[0] = kind;
        k[1..].copy_from_slice(&d);
        k
    })
}

fn sync_request() -> impl Strategy<Value = SyncRequest> {
    (
        prop::collection::vec(store_path(), 0..6),
        prop::collection::vec((store_path(), any::<[u8; 32]>()), 0..6),
        any::<bool>(),
        any::<u64>(),
    )
        .prop_map(|(want, have, deltas, budget)| SyncRequest {
            want,
            have,
            deltas,
            budget,
        })
}

fn trailer() -> impl Strategy<Value = SyncTrailer> {
    any::<[u64; 7]>().prop_map(|v| SyncTrailer {
        paths: v[0],
        based: v[1],
        objects: v[2],
        object_bytes: v[3],
        deltas: v[4],
        delta_bytes: v[5],
        skipped: v[6],
    })
}

fn sync_item() -> impl Strategy<Value = SyncItem> {
    let bytes = || prop::collection::vec(any::<u8>(), 1..64);
    prop_oneof![
        bytes().prop_map(SyncItem::Record),
        object_key().prop_map(SyncItem::Absent),
        (store_path(), prop::collection::vec(any::<u8>(), 0..64))
            .prop_map(|(path, manifest)| SyncItem::Manifest { path, manifest }),
        store_path().prop_map(SyncItem::Unavailable),
        bytes().prop_map(SyncItem::Delta),
        store_path().prop_map(SyncItem::PathDone),
        trailer().prop_map(SyncItem::Trailer),
    ]
}

fn stage_result() -> impl Strategy<Value = StageResult> {
    prop_oneof![
        Just(StageResult::Adopted),
        "\\PC{0,20}".prop_map(StageResult::Refused),
        prop::collection::vec(object_key(), 0..4).prop_map(StageResult::Missing),
        Just(StageResult::NoTree),
    ]
}

fn stage_results() -> impl Strategy<Value = Vec<(StorePath, StageResult)>> {
    prop::collection::vec((store_path(), stage_result()), 0..6)
}

fn stream(items: &[SyncItem]) -> Vec<u8> {
    let mut out = Vec::new();
    for i in items {
        encode_sync_item(&mut out, i);
    }
    out
}

// ---------------------------------------------------------------------------
// Mutations
// ---------------------------------------------------------------------------

const INTERESTING: &[u64] = &[
    0,
    1,
    2,
    3,
    7,
    8,
    32,
    33,
    40,
    0xff,
    0xffff,
    0xffff_ffff,
    MAX_SYNC_WANT as u64,
    MAX_SYNC_WANT as u64 + 1,
    MAX_SYNC_HINTS as u64 + 1,
    MAX_RECORD,
    MAX_RECORD + 1,
    i64::MAX as u64,
    u64::MAX,
];

#[derive(Debug, Clone)]
enum Mutation {
    Xor(Index, u8),
    Insert(Index, Vec<u8>),
    Remove(Index, usize),
    Truncate(Index),
    /// A little-endian `u64` written over 8 aligned bytes (or fewer at the
    /// end).
    Word(Index, u64),
    Splice(Index, Index, usize),
}

fn mutations() -> impl Strategy<Value = Vec<Mutation>> {
    let m = prop_oneof![
        3 => (any::<Index>(), 1u8..).prop_map(|(i, b)| Mutation::Xor(i, b)),
        1 => (any::<Index>(), prop::collection::vec(any::<u8>(), 1..16))
            .prop_map(|(i, b)| Mutation::Insert(i, b)),
        1 => (any::<Index>(), 1usize..48).prop_map(|(i, n)| Mutation::Remove(i, n)),
        1 => any::<Index>().prop_map(Mutation::Truncate),
        3 => (any::<Index>(), prop::sample::select(INTERESTING))
            .prop_map(|(i, v)| Mutation::Word(i, v)),
        1 => (any::<Index>(), any::<Index>(), 1usize..48)
            .prop_map(|(a, b, n)| Mutation::Splice(a, b, n)),
    ];
    prop::collection::vec(m, 1..4)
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
// Checks
// ---------------------------------------------------------------------------

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Reads a sync stream to its end or first error.
fn read_stream(b: &[u8]) -> (Vec<SyncItem>, usize, bool) {
    runtime().block_on(async {
        let mut r = b;
        let mut items = Vec::new();
        let ok = loop {
            match read_sync_item(&mut r).await {
                Ok(Some(i)) => items.push(i),
                Ok(None) => break true,
                Err(_) => break false,
            }
        };
        (items, r.len(), ok)
    })
}

fn check_request(b: &[u8]) -> Result<(), TestCaseError> {
    let decoded = SyncRequest::decode(b);
    prop_assert_eq!(
        cas::check_stream_request(Op::CasSync, b).is_ok(),
        decoded.is_ok()
    );
    if let Ok(req) = decoded {
        prop_assert!(req.want.len() <= MAX_SYNC_WANT && req.have.len() <= MAX_SYNC_HINTS);
        prop_assert_eq!(req.encode(), b);
    }
    Ok(())
}

/// Every entry read re-encodes to the bytes consumed, within bounds.
fn check_stream(b: &[u8]) -> Result<(), TestCaseError> {
    let (items, rest, ok) = read_stream(b);
    let again = stream(&items);
    for i in &items {
        if let SyncItem::Record(r) | SyncItem::Delta(r) = i {
            prop_assert!(!r.is_empty() && r.len() as u64 <= MAX_RECORD);
        }
    }
    prop_assert!(again.len() + rest <= b.len());
    prop_assert_eq!(&again[..], &b[..again.len()]);
    if ok {
        prop_assert_eq!(again.len(), b.len());
    }
    Ok(())
}

fn check_stage_results(b: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(v) = decode_stage_results(b) {
        let again = encode_stage_results(&v);
        let back = decode_stage_results(&again).ok();
        prop_assert_eq!(back.as_ref(), Some(&v));
        let lossless = v
            .iter()
            .all(|(_, r)| !matches!(r, StageResult::Refused(s) if s.contains('\u{fffd}')));
        if lossless {
            prop_assert_eq!(&again[..], b);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn requests_round_trip(req in sync_request()) {
        let b = req.encode();
        prop_assert_eq!(SyncRequest::decode(&b).ok(), Some(req));
        check_request(&b)?;
    }

    #[test]
    fn mutated_requests(req in sync_request(), ms in mutations()) {
        check_request(&mutate(&req.encode(), &ms))?;
    }

    #[test]
    fn arbitrary_requests(b in prop::collection::vec(any::<u8>(), 0..256)) {
        check_request(&b)?;
    }

    #[test]
    fn streams_round_trip(items in prop::collection::vec(sync_item(), 0..8)) {
        let b = stream(&items);
        let (back, rest, ok) = read_stream(&b);
        prop_assert!(ok);
        prop_assert_eq!(rest, 0);
        prop_assert_eq!(back, items);
    }

    #[test]
    fn mutated_streams(items in prop::collection::vec(sync_item(), 1..8), ms in mutations()) {
        check_stream(&mutate(&stream(&items), &ms))?;
    }

    #[test]
    fn arbitrary_streams(b in prop::collection::vec(any::<u8>(), 0..256)) {
        check_stream(&b)?;
    }

    #[test]
    fn stage_results_round_trip(rs in stage_results()) {
        let b = encode_stage_results(&rs);
        prop_assert_eq!(decode_stage_results(&b).ok(), Some(rs));
    }

    #[test]
    fn mutated_stage_results(rs in stage_results(), ms in mutations()) {
        check_stage_results(&mutate(&encode_stage_results(&rs), &ms))?;
    }

    #[test]
    fn arbitrary_stage_results(b in prop::collection::vec(any::<u8>(), 0..256)) {
        check_stage_results(&b)?;
    }
}

/// Declared counts and lengths are bounded before anything is allocated
/// from them.
#[test]
fn declared_sizes_are_bounded() {
    // `MAX_SYNC_WANT + 1` wanted paths, none present.
    let mut b = Vec::new();
    b.extend_from_slice(&(MAX_SYNC_WANT as u64 + 1).to_le_bytes());
    assert!(SyncRequest::decode(&b).is_err());
    // A huge hint count after no wanted paths.
    let mut b = 0u64.to_le_bytes().to_vec();
    b.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(SyncRequest::decode(&b).is_err());
    // A deltas flag that is neither 0 nor 1.
    let mut b = SyncRequest::default().encode();
    let at = b.len() - 16;
    b[at] = 2;
    assert!(SyncRequest::decode(&b).is_err());
    // Entries of length 0 and above `MAX_RECORD`, and an unknown tag.
    for (tag, len) in [(3u64, 0u64), (5, MAX_RECORD + 1), (1, u64::MAX), (8, 1)] {
        let mut b = tag.to_le_bytes().to_vec();
        b.extend_from_slice(&len.to_le_bytes());
        b.push(0);
        let (items, _, ok) = read_stream(&b);
        assert!(items.is_empty() && !ok, "tag {tag} len {len}");
    }
    // A stage result count far beyond the body.
    assert!(decode_stage_results(&u64::MAX.to_le_bytes()).is_err());
}
