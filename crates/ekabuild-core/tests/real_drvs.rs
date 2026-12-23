//! Real derivations from this machine's `/nix/store`, read-only.
//!
//! For a sample of `.drv` files: parse, print byte-identical, recompute the
//! `.drv` path from its contents, and recompute every input-addressed and
//! fixed-output path (`checkInvariants`, reading input derivations from the
//! store). Ignored by default; run with
//!
//! ```sh
//! cargo test --release -p ekabuild-core --test real_drvs -- --ignored --nocapture
//! ```
//!
//! `EKABUILD_REAL_DRV_SAMPLE` sets the sample size (default 5000; 0 = all).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use ekabuild_core::derivation::{
    Derivation, DerivationError, DerivationInputs, DerivationOutput, ExperimentalFeatures,
    MaskedHashCache, Masker, StructuredAttrs, dump_canonical, json, name_from_path,
};
use ekabuild_core::{StoreDir, StorePath};

fn read_drv(dir: &StoreDir, p: &StorePath) -> Result<(Vec<u8>, Derivation), DerivationError> {
    let bytes = std::fs::read(Path::new(dir.as_str()).join(p.base_name()))
        .map_err(|e| DerivationError::Read(format!("{p}: {e}")))?;
    let drv = Derivation::parse_aterm(dir, &bytes, name_from_path(p)?, ExperimentalFeatures::ALL)?;
    Ok((bytes, drv))
}

fn dump_canonical_attrs(sa: &StructuredAttrs) -> String {
    dump_canonical(&serde_json::Value::Object(sa.attrs.clone()))
}

#[test]
#[ignore = "reads /nix/store; run explicitly"]
fn real_store_derivations() {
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
        .unwrap_or(5000);
    let step = all.len().checked_div(want).unwrap_or(1).max(1);
    let sample: Vec<&StorePath> = all.iter().step_by(step).collect();

    let cache = MaskedHashCache::default();
    let reader = |p: &StorePath| read_drv(&dir, p).map(|(_, d)| d);
    let m = Masker {
        store_dir: &dir,
        read: &reader,
        cache: &cache,
        xp: ExperimentalFeatures::ALL,
    };

    let (mut parsed, mut roundtrip, mut drv_path_ok) = (0, 0, 0);
    let (mut ia_drvs, mut ia_outputs, mut fixed_drvs, mut other_drvs) = (0, 0, 0, 0);
    let (mut invariants_ok, mut warnings) = (0, 0);
    let (mut structured, mut canonical_json, mut json_roundtrip) = (0, 0, 0);
    let mut failures: Vec<String> = Vec::new();
    let started = std::time::Instant::now();
    for p in &sample {
        let (bytes, drv) = match read_drv(&dir, p) {
            Ok(x) => x,
            Err(e) => {
                failures.push(format!("parse {p}: {e}"));
                continue;
            }
        };
        parsed += 1;
        match drv.to_aterm(&dir) {
            Ok(b) if b == bytes => roundtrip += 1,
            Ok(_) => failures.push(format!("round trip {p}")),
            Err(e) => failures.push(format!("print {p}: {e}")),
        }
        match drv.store_path(&dir) {
            Ok(q) if q == **p => drv_path_ok += 1,
            Ok(q) => failures.push(format!("drv path {p}: computed {q}")),
            Err(e) => failures.push(format!("drv path {p}: {e}")),
        }
        // JSON → ATerm uses the canonical `__json` dump, so this also checks
        // it against what C++ Nix wrote.
        if let Some(sa) = &drv.structured_attrs {
            structured += 1;
            if sa.verbatim.as_deref() == Some(dump_canonical_attrs(sa).as_str()) {
                canonical_json += 1;
            }
        }
        match json::to_json(&drv)
            .and_then(|j| json::from_json::<DerivationInputs>(&j, ExperimentalFeatures::ALL))
        {
            Ok(back) if back.to_aterm(&dir).ok().as_ref() == Some(&bytes) => json_roundtrip += 1,
            Ok(_) => failures.push(format!("JSON round trip {p}")),
            Err(e) => failures.push(format!("JSON {p}: {e}")),
        }
        let kind = drv.drv_type();
        match &kind {
            Ok(t) if t.is_fixed() => fixed_drvs += 1,
            Ok(t) if t.has_known_output_paths() => {
                ia_drvs += 1;
                ia_outputs += drv
                    .outputs
                    .values()
                    .filter(|o| matches!(o, DerivationOutput::InputAddressed { .. }))
                    .count();
            }
            _ => other_drvs += 1,
        }
        match m.check_invariants_at(&drv, p) {
            Ok(w) => {
                invariants_ok += 1;
                warnings += w.len();
            }
            Err(e) => failures.push(format!("invariants {p} ({kind:?}): {e}")),
        }
    }
    println!(
        "real drvs: {} in store, sampled {}, parsed {parsed}, byte-identical {roundtrip}, \
         drv path recomputed {drv_path_ok}, JSON round trip {json_roundtrip}, invariants ok {invariants_ok} (warnings {warnings}); \
         structured attrs {structured} ({canonical_json} canonical); \
         input-addressed {ia_drvs} ({ia_outputs} outputs), fixed-output {fixed_drvs}, other {other_drvs}; \
         masked-hash cache {} entries; {:.1?}",
        all.len(),
        sample.len(),
        cache.len(),
        started.elapsed()
    );
    for f in failures.iter().take(20) {
        println!("  FAIL {f}");
    }
    assert!(failures.is_empty(), "{} failures", failures.len());
}
