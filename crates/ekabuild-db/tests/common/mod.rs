//! Shared test helpers.
#![allow(dead_code, unreachable_pub, clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use ekabuild_core::{
    ContentAddress, Hash, HashAlgo, HashFormat, Signature, StorePath, UnkeyedValidPathInfo,
    ValidPathInfo, nix32,
};
use ekabuild_db::{NewPath, PathState};

/// A store path with a hash derived from `seed`.
pub fn sp(seed: u32, name: &str) -> StorePath {
    let mut h = [0u8; 20];
    h[..4].copy_from_slice(&seed.to_be_bytes());
    h[19] = 0x5a;
    StorePath::from_base_name(&format!("{}-{name}", nix32::encode(&h))).unwrap()
}

pub fn nar_hash(p: &StorePath) -> Hash {
    Hash::compute(HashAlgo::Sha256, p.base_name().as_bytes())
}

pub fn info(p: &StorePath, refs: &[&StorePath]) -> ValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(nar_hash(p));
    i.nar_size = 1000 + p.base_name().len() as u64;
    i.registration_time = 1_700_000_000;
    i.references = refs.iter().map(|r| (*r).clone()).collect();
    ValidPathInfo {
        path: p.clone(),
        info: i,
    }
}

pub fn new_path(p: &StorePath, refs: &[&StorePath], state: PathState) -> NewPath {
    NewPath::new(info(p, refs), state)
}

pub fn sig(name: &str, byte: u8) -> Signature {
    Signature {
        key_name: name.into(),
        sig: vec![byte; 64],
    }
}

pub fn sigs(list: &[Signature]) -> BTreeSet<Signature> {
    list.iter().cloned().collect()
}

pub fn ca_text(h: &Hash) -> ContentAddress {
    ContentAddress::parse(&format!("text:{}", h.to_string_as(HashFormat::Nix32, true))).unwrap()
}

/// `$EKABUILD_NIX_SRC` (default: sibling checkout `../nix`).
pub fn nix_src() -> PathBuf {
    let root = std::env::var_os("EKABUILD_NIX_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nix"));
    let schema = root.join("src/libstore/schema.sql");
    assert!(
        schema.is_file(),
        "upstream Nix source not found: {} does not exist. Set EKABUILD_NIX_SRC to a \
         checkout of Nix 2.37.0 (2984107c).",
        schema.display()
    );
    root
}
