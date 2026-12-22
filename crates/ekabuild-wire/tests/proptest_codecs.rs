//! Property tests for the primitive codecs and the typed decoders:
//! round trips, and truncated or arbitrary input is always an error,
//! never a panic.

// Test helpers outside `#[test]` fns unwrap too; placeholder names mirror upstream.
#![allow(clippy::unwrap_used, clippy::disallowed_names)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use ekabuild_core::{BuildResult, DerivedPath, KeyedBuildResult, StorePath, ValidPathInfo};
use ekabuild_wire::primitives::{
    FramedReader, FramedWriter, read_bool, read_bytes, read_i64, read_strings, read_u64,
    write_bool, write_bytes, write_framed, write_i64, write_strings, write_u64,
};
use ekabuild_wire::serve::BuildOptions;
use ekabuild_wire::version::FEATURE_REALISATION_WITH_PATH;
use ekabuild_wire::worker::ClientHandshakeInfo;
use ekabuild_wire::{VersionNumber, WireContext, WorkerVersion};
use proptest::prelude::*;

fn contexts() -> Vec<WireContext> {
    let mut v = vec![WireContext::common()];
    for minor in [10u8, 15, 16, 27, 28, 29, 30, 33, 35, 37, 38] {
        v.push(WireContext::worker(WorkerVersion::new(1, minor)));
    }
    v.push(WireContext::worker(
        WorkerVersion::new(1, 38).with_features([FEATURE_REALISATION_WITH_PATH]),
    ));
    for minor in 1u8..=8 {
        v.push(WireContext::serve(VersionNumber::new(2, minor)));
    }
    v
}

const NIX32: &str = "0123456789abcdfghijklmnpqrsvwxyz";

fn store_path() -> impl Strategy<Value = StorePath> {
    (
        proptest::collection::vec(0usize..32, 32),
        "[a-zA-Z0-9+._?=][a-zA-Z0-9+._?=-]{0,20}",
    )
        .prop_filter_map("valid name", |(hash, name)| {
            let h: String = hash.iter().map(|&i| NIX32.as_bytes()[i] as char).collect();
            StorePath::from_base_name(&format!("{h}-{name}")).ok()
        })
}

/// Decoding must never panic on any input, whatever it returns.
fn decode_all_types(ctx: &WireContext, bytes: &[u8]) {
    let _ = ctx.decode_exact::<BuildResult>(bytes);
    let _ = ctx.decode_exact::<KeyedBuildResult>(bytes);
    let _ = ctx.decode_exact::<ValidPathInfo>(bytes);
    let _ = ctx.decode_exact::<DerivedPath>(bytes);
    let _ = ctx.decode_exact::<ekabuild_core::SingleDerivedPath>(bytes);
    let _ = ctx.decode_exact::<ekabuild_core::Realisation>(bytes);
    let _ = ctx.decode_exact::<Option<ekabuild_core::UnkeyedRealisation>>(bytes);
    let _ = ctx.decode_exact::<ekabuild_core::UnkeyedValidPathInfo>(bytes);
    let _ = ctx.decode_exact::<ClientHandshakeInfo>(bytes);
    let _ = ctx.decode_exact::<BuildOptions>(bytes);
    let _ = ctx.decode_exact::<Vec<BTreeSet<String>>>(bytes);
    let _ = ctx.decode_exact::<BTreeMap<String, Option<StorePath>>>(bytes);
    let _ = ctx.decode_exact::<ekabuild_wire::legacy::LegacyRealisation>(bytes);
}

proptest! {
    #[test]
    fn u64_round_trip(n: u64) {
        let mut v = Vec::new();
        write_u64(&mut v, n).unwrap();
        prop_assert_eq!(v.len(), 8);
        prop_assert_eq!(read_u64(&mut v.as_slice()).unwrap(), n);
        for len in 0..8 {
            prop_assert!(read_u64(&mut &v[..len]).is_err());
        }
    }

    #[test]
    fn i64_and_bool(n in 0i64..=i64::MAX, b: bool, bad in 2u64..) {
        let mut v = Vec::new();
        write_i64(&mut v, n).unwrap();
        write_bool(&mut v, b).unwrap();
        write_u64(&mut v, bad).unwrap();
        let mut r = v.as_slice();
        prop_assert_eq!(read_i64(&mut r).unwrap(), n);
        prop_assert_eq!(read_bool(&mut r).unwrap(), b);
        prop_assert!(read_bool(&mut r).is_err());
    }

    #[test]
    fn bytes_round_trip(data in proptest::collection::vec(any::<u8>(), 0..100)) {
        let mut v = Vec::new();
        write_bytes(&mut v, &data).unwrap();
        prop_assert_eq!(v.len() % 8, 0);
        prop_assert_eq!(read_bytes(&mut v.as_slice(), u64::MAX).unwrap(), data.clone());
        for len in 0..v.len() {
            prop_assert!(read_bytes(&mut &v[..len], u64::MAX).is_err());
        }
        // Any non-zero padding byte is rejected.
        let pad_start = 8 + data.len();
        for i in pad_start..v.len() {
            let mut bad = v.clone();
            bad[i] = 1;
            prop_assert!(read_bytes(&mut bad.as_slice(), u64::MAX).is_err());
        }
        if !data.is_empty() {
            prop_assert!(read_bytes(&mut v.as_slice(), data.len() as u64 - 1).is_err());
        }
    }

    #[test]
    fn strings_round_trip(items in proptest::collection::vec(".{0,12}", 0..8)) {
        let mut v = Vec::new();
        write_strings(&mut v, items.iter().map(String::as_str)).unwrap();
        prop_assert_eq!(read_strings(&mut v.as_slice(), 1 << 20).unwrap(), items.clone());
        for len in 0..v.len() {
            prop_assert!(read_strings(&mut &v[..len], 1 << 20).is_err());
        }
    }

    #[test]
    fn framed_round_trip(
        data in proptest::collection::vec(any::<u8>(), 0..300),
        chunk in 1usize..64,
    ) {
        let mut v = Vec::new();
        write_framed(&mut v, &data, chunk).unwrap();
        let mut fr = FramedReader::new(v.as_slice(), 1 << 20);
        prop_assert_eq!(fr.read_to_end_bounded(1 << 20).unwrap(), data.clone());
        prop_assert!(fr.is_finished());
        for len in 0..v.len() {
            let mut fr = FramedReader::new(&v[..len], 1 << 20);
            prop_assert!(fr.read_to_end_bounded(1 << 20).is_err());
        }

        let mut fw = FramedWriter::new(Vec::new());
        for c in data.chunks(chunk) {
            fw.write_all(c).unwrap();
        }
        prop_assert_eq!(fw.finish().unwrap(), v);
    }

    #[test]
    fn store_path_sets_round_trip(
        paths in proptest::collection::btree_set(store_path(), 0..6),
        opt in proptest::option::of(store_path()),
    ) {
        for ctx in contexts() {
            let value = (paths.clone(), opt.clone());
            let bytes = ctx.encode_to_vec(&value).unwrap();
            prop_assert_eq!(
                ctx.decode_exact::<(BTreeSet<StorePath>, Option<StorePath>)>(&bytes).unwrap(),
                value
            );
            for len in 0..bytes.len() {
                prop_assert!(
                    ctx.decode_exact::<(BTreeSet<StorePath>, Option<StorePath>)>(&bytes[..len])
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn arbitrary_input_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        for ctx in contexts() {
            decode_all_types(&ctx, &bytes);
        }
    }

    /// Mostly-valid input: small numbers and short strings, so decoders
    /// get deeper than the first length check.
    #[test]
    fn structured_input_never_panics(
        words in proptest::collection::vec(prop_oneof![0u64..4, Just(32u64), any::<u64>()], 0..24),
    ) {
        let mut bytes = Vec::new();
        for w in words {
            bytes.write_all(&w.to_le_bytes()).unwrap();
        }
        for ctx in contexts() {
            decode_all_types(&ctx, &bytes);
        }
    }
}

#[test]
fn encodings_round_trip_at_every_version() {
    // Every encodable typed value decodes back to itself at each version.
    let p = |s: &str| StorePath::from_base_name(s).unwrap();
    let info = ekabuild_core::UnkeyedValidPathInfo::new(ekabuild_core::Hash::compute(
        ekabuild_core::HashAlgo::Sha256,
        b"x",
    ));
    for ctx in contexts() {
        // Serve < 2.4 doesn't carry the NAR hash (decodes as `Hash::dummy`).
        let lossy = ctx
            .serve_version()
            .is_some_and(|v| v < VersionNumber::new(2, 4));
        if let (false, Ok(b)) = (lossy, ctx.encode_to_vec(&info)) {
            assert_eq!(
                ctx.decode_exact::<ekabuild_core::UnkeyedValidPathInfo>(&b)
                    .unwrap(),
                info
            );
        }
        let dp = DerivedPath::built(
            p("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar.drv"),
            ekabuild_core::OutputsSpec::names(["out"]),
        );
        if let Ok(b) = ctx.encode_to_vec(&dp) {
            assert_eq!(ctx.decode_exact::<DerivedPath>(&b).unwrap(), dp);
        }
    }
}
