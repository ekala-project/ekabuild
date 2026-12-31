//! Coverage-guided fuzzing of ekabuild's untrusted-input decoders
//! (Decision 42 (a), `docs/fuzzing.md`).
//!
//! Each target in `fuzz_targets/` is one line calling a check of
//! [`checks`]: the decoder must never panic, and whatever it accepts must
//! re-encode to the input (canonical formats) or be a fixed point of
//! decode-encode-decode (formats with several spellings), as the proptest
//! suites of the main workspace (`crates/*/tests/fuzz_*.rs`) check. A
//! failed check panics, which libFuzzer reports as a crash.
//!
//! [`seeds`] generates the seed corpora from this repository's own
//! encoders (`cargo run --bin gen-corpus`); nothing is copied from
//! upstream test data.

pub mod checks;
pub mod seeds;

use std::sync::OnceLock;

/// Every fuzz target, with what it covers. `fuzz_targets/<name>.rs` calls
/// `checks::<name>`; [`seeds::corpus`] has seeds for each.
pub const TARGETS: &[(&str, &str)] = &[
    (
        "nar_parse",
        "NAR parser (`copy_nar`, event walk, `NarHasher`)",
    ),
    (
        "nar_restore",
        "NAR restore into a directory (`restore_nar`)",
    ),
    (
        "nar_ingest",
        "NAR ingestion into the CAS (`Store::ingest_nar`)",
    ),
    ("derivation", "ATerm derivations (`aterm::parse`)"),
    ("narinfo", "`.narinfo` text (`NarInfo::parse`)"),
    (
        "worker_request",
        "worker op arguments (`Request::read`, `Response::decode`)",
    ),
    (
        "worker_session",
        "whole daemon sessions (handshake, ops) on default handlers",
    ),
    (
        "private_ops",
        "bodies of ekabuild's private ops (cas, peer, trees, reserve)",
    ),
    ("cas_record_stream", "CAS record streams (`cas::read_item`)"),
    ("sync_request", "`CasSync` request (`SyncRequest::decode`)"),
    (
        "sync_stream",
        "`CasSync` response / `CasStage` body (`read_sync_item`)",
    ),
    (
        "stage_results",
        "`CasStage` response (`decode_stage_results`)",
    ),
    (
        "sync_roundtrip",
        "CasSync/CasStage values (arbitrary) round-trip",
    ),
    ("ekacas_directory", "`directory.v1`"),
    ("ekacas_blob_index", "`blob.v1`"),
    ("ekacas_record", "`EKOB` records and `delta.v1` records"),
    ("ekacas_pack", "`EKBPACK1` packs and delta packs"),
    ("ekacas_delta", "`delta.v1` (decode, apply)"),
    ("ekacas_manifest_v1", "`ekm.v1` content"),
    ("ekacas_manifest_v2", "`ekm.v2` content"),
    ("ekacas_listing", "`EKC1` closure listings"),
    ("ekacas_files", "whole (zstd) manifest and listing files"),
    ("ekacas_cas_root", "`CASRoot` text"),
    ("ekacas_cas_sig", "`CASSig` signatures and public keys"),
];

/// The check of `target`.
pub fn check(target: &str) -> Option<fn(&[u8])> {
    use checks::*;
    Some(match target {
        "nar_parse" => nar_parse,
        "nar_restore" => nar_restore,
        "nar_ingest" => nar_ingest,
        "derivation" => derivation,
        "narinfo" => narinfo,
        "worker_request" => worker_request,
        "worker_session" => worker_session,
        "private_ops" => private_ops,
        "cas_record_stream" => cas_record_stream,
        "sync_request" => sync_request,
        "sync_stream" => sync_stream,
        "stage_results" => stage_results,
        "sync_roundtrip" => sync_roundtrip,
        "ekacas_directory" => ekacas_directory,
        "ekacas_blob_index" => ekacas_blob_index,
        "ekacas_record" => ekacas_record,
        "ekacas_pack" => ekacas_pack,
        "ekacas_delta" => ekacas_delta,
        "ekacas_manifest_v1" => ekacas_manifest_v1,
        "ekacas_manifest_v2" => ekacas_manifest_v2,
        "ekacas_listing" => ekacas_listing,
        "ekacas_files" => ekacas_files,
        "ekacas_cas_root" => ekacas_cas_root,
        "ekacas_cas_sig" => ekacas_cas_sig,
        _ => return None,
    })
}

/// A current-thread runtime shared by the async decoders' checks.
pub fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

#[cfg(test)]
mod tests {
    use ekabuild_wire::aio::ReadLimits;
    use ekabuild_wire::cas;
    use ekabuild_wire::daemon::Request;
    use ekabuild_wire::worker::Op;

    /// The seeds are valid inputs, not rejected ones (a seed that fails to
    /// decode only explores error paths).
    #[test]
    fn seeds_decode() {
        for s in super::seeds::corpus("worker_request") {
            let op = Op::ALL[usize::from(s[1]) % Op::ALL.len()];
            let ctx = ekabuild_wire::WireContext::worker(
                ekabuild_wire::WorkerVersion::new(1, 38)
                    .with_features([ekabuild_wire::version::FEATURE_REALISATION_WITH_PATH]),
            );
            let r = super::runtime().block_on(async {
                let mut r = &s[2..];
                let req = Request::read(op, &ctx, &mut r, ReadLimits::default()).await;
                (req.is_ok(), r.is_empty())
            });
            assert_eq!(r, (true, true), "{op:?}");
        }
        for s in super::seeds::corpus("sync_request") {
            cas::SyncRequest::decode(&s).unwrap();
        }
        for s in super::seeds::corpus("stage_results") {
            cas::decode_stage_results(&s).unwrap();
        }
        for s in super::seeds::corpus("sync_stream") {
            let n = super::runtime().block_on(async {
                let mut r = &s[..];
                let mut n = 0;
                while cas::read_sync_item(&mut r).await.unwrap().is_some() {
                    n += 1;
                }
                n
            });
            assert!(n > 8);
        }
        for s in super::seeds::corpus("ekacas_manifest_v2") {
            ekacas::ManifestV2::decode_content(&s).unwrap();
        }
        for s in super::seeds::corpus("narinfo") {
            let s = std::str::from_utf8(&s).unwrap();
            ekabuild_subst::NarInfo::parse(&ekabuild_core::StoreDir::default(), s, "x").unwrap();
        }
        for s in super::seeds::corpus("derivation") {
            ekabuild_core::derivation::aterm::parse(
                &ekabuild_core::StoreDir::default(),
                &s,
                "foo",
                ekabuild_core::derivation::ExperimentalFeatures::ALL,
                false,
            )
            .unwrap();
        }
        for (i, s) in super::seeds::corpus("private_ops").iter().enumerate() {
            // A selector byte, then the body (empty for `TreesAdded(0)`).
            assert!(!s.is_empty(), "private_ops seed {i}");
        }
    }
}
