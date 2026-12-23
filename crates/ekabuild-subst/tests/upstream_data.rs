//! Checks against upstream Nix data, read at test time from
//! `$EKABUILD_NIX_SRC` (default: the sibling checkout `../nix`).
//!
//! - `doc/manual/source/protocols/binary-cache/narinfo.md`: the example
//!   narinfo, which describes the same object as
//! - `src/libstore-tests/data/nar-info/json-2/impure.json`: the golden JSON
//!   of upstream's `NarInfo` unit test.

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use ekabuild_core::{Hash, HashFormat, StoreDir};
use ekabuild_subst::{Compression, NarInfo};

fn nix_src() -> PathBuf {
    std::env::var_os("EKABUILD_NIX_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nix"))
}

fn read(rel: &str) -> String {
    let p = nix_src().join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| {
        panic!(
            "reading {}: {e}. Set EKABUILD_NIX_SRC to a checkout of Nix 2.37.0 (2984107c).",
            p.display()
        )
    })
}

/// The first fenced code block after "## Example".
fn manual_example() -> String {
    let md = read("doc/manual/source/protocols/binary-cache/narinfo.md");
    let after = md.split("## Example").nth(1).expect("example section");
    let block = after.split("```").nth(1).expect("code block");
    // Drop the (empty) info string line.
    block.split_once('\n').expect("newline").1.to_owned()
}

#[test]
fn manual_example_matches_golden_json() {
    let text = manual_example();
    let dir = StoreDir::default();
    let ni = NarInfo::parse(&dir, &text, "manual").unwrap();

    let json: serde_json::Value =
        serde_json::from_str(&read("src/libstore-tests/data/nar-info/json-2/impure.json")).unwrap();
    let s = |k: &str| json[k].as_str().unwrap().to_owned();

    assert_eq!(ni.path.base_name(), "n5wkd9frr45pa74if5gpz9j7mifg27fh-foo");
    assert!(ni.references.contains(&ni.path));
    assert_eq!(
        ni.compression,
        Compression::parse(&s("compression")).unwrap()
    );
    assert_eq!(
        ni.file_hash
            .as_ref()
            .unwrap()
            .to_string_as(HashFormat::Sri, true),
        s("downloadHash")
    );
    assert_eq!(ni.file_size, json["downloadSize"].as_u64().unwrap());
    assert_eq!(
        ni.nar_hash.to_string_as(HashFormat::Sri, true),
        s("narHash")
    );
    assert_eq!(ni.nar_size, json["narSize"].as_u64().unwrap());
    // The manual's URL carries a query string; the JSON's doesn't.
    assert!(ni.url.starts_with(&s("url")));
    assert_eq!(ni.deriver.as_ref().unwrap().base_name(), s("deriver"));
    let refs: Vec<String> = ni
        .references
        .iter()
        .map(|r| r.base_name().to_owned())
        .collect();
    let jrefs: Vec<String> = json["references"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(refs, jrefs);
    let sigs: Vec<String> = ni.sigs.iter().map(ToString::to_string).collect();
    let jsigs: Vec<String> = json["signatures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(sigs, jsigs);
    let ca = ni.ca.as_ref().unwrap();
    assert_eq!(ca.method_algo(), "r:sha256");
    assert_eq!(
        ca.hash,
        Hash::parse_any_prefixed(&s_nested(&json, "ca", "hash")).unwrap()
    );

    // Serialisation reproduces the manual's text byte for byte.
    assert_eq!(ni.to_string(&dir), text);
}

fn s_nested(j: &serde_json::Value, a: &str, b: &str) -> String {
    j[a][b].as_str().unwrap().to_owned()
}

/// The fingerprint upstream's `fingerprint` would compute for the example,
/// assembled from its documented parts (`nix:src/libstore/path-info.cc`).
#[test]
fn manual_example_fingerprint() {
    let dir = StoreDir::default();
    let ni = NarInfo::parse(&dir, &manual_example(), "manual").unwrap();
    let fp = ekabuild_subst::signing::fingerprint(&dir, &ni.to_path_info()).unwrap();
    assert_eq!(
        fp,
        "1;/nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-foo;\
         sha256:09ymwqf5i9q7d4dm7x4pjjcqqj0qrcp5lnznbh42gfsci5hcbqqm;34878;\
         /nix/store/g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar,\
         /nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-foo"
    );
}
