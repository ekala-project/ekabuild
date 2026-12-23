//! Upstream golden data for realisations (build-trace entries):
//! `$EKABUILD_NIX_SRC/src/libstore-tests/data/realisation/*`, as
//! `nix:src/libstore-tests/realisation.cc` uses it. Read at test time,
//! never copied.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use ekabuild_core::{DrvOutput, StorePath, UnkeyedRealisation};
use serde_json::Value;

fn data(rel: &str) -> String {
    let root = std::env::var_os("EKABUILD_NIX_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nix"));
    let dir = root.join("src/libstore-tests/data/realisation");
    assert!(
        dir.is_dir(),
        "upstream Nix source not found at {}. Set EKABUILD_NIX_SRC to a checkout of Nix \
         2.37.0 (2984107c); golden tests must not pass silently without it.",
        root.display()
    );
    std::fs::read_to_string(dir.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn key(v: &Value) -> DrvOutput {
    DrvOutput {
        drv_path: StorePath::from_base_name(v["drvPath"].as_str().unwrap()).unwrap(),
        output_name: v["outputName"].as_str().unwrap().to_owned(),
    }
}

#[test]
fn unkeyed_json_round_trips() {
    for f in ["unkeyed-simple.json", "unkeyed-with-signature.json"] {
        let text = data(f);
        let r = UnkeyedRealisation::from_json(&text).unwrap();
        let want: Value = serde_json::from_str(&text).unwrap();
        let got: Value = serde_json::from_str(&r.to_json()).unwrap();
        assert_eq!(got, want, "{f}");
    }
}

#[test]
fn keyed_values_and_fingerprints() {
    for (f, fp) in [
        ("simple.json", "simple-fingerprint.txt"),
        ("with-signature.json", "with-signature-fingerprint.txt"),
    ] {
        let v: Value = serde_json::from_str(&data(f)).unwrap();
        let id = key(&v["key"]);
        let r = UnkeyedRealisation::from_json(&v["value"].to_string()).unwrap();
        assert_eq!(r.fingerprint(&id), data(fp).trim_end_matches('\n'), "{f}");
    }
}

#[test]
fn unstructured_signatures_parse() {
    let v: Value = serde_json::from_str(&data("with-signature-unstructured.json")).unwrap();
    let structured: Value = serde_json::from_str(&data("with-signature.json")).unwrap();
    let a = UnkeyedRealisation::from_json(&v["value"].to_string()).unwrap();
    let b = UnkeyedRealisation::from_json(&structured["value"].to_string()).unwrap();
    assert_eq!(a, b);
}

#[test]
fn rejects_missing_out_path() {
    assert!(UnkeyedRealisation::from_json(r#"{"signatures":[]}"#).is_err());
    assert!(UnkeyedRealisation::from_json("[]").is_err());
}
