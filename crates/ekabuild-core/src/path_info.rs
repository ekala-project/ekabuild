//! Store object metadata.
//!
//! Mirrors upstream `nix:src/libstore/path-info.cc`
//! (`UnkeyedValidPathInfo`, `ValidPathInfo`).

use std::collections::BTreeSet;

use crate::content_address::{ContentAddress, ContentAddressMethod};
use crate::hash::{Hash, HashAlgo};
use crate::signature::Signature;
use crate::store_path::{MakeStorePathError, StoreDir, StorePath};

/// Metadata of a store object, without its path (`UnkeyedValidPathInfo`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UnkeyedValidPathInfo {
    pub deriver: Option<StorePath>,
    /// Hash of the NAR serialisation.
    pub nar_hash: Hash,
    pub references: BTreeSet<StorePath>,
    /// Seconds since the epoch.
    pub registration_time: i64,
    pub nar_size: u64,
    /// Whether the path was built locally ("ultimately trusted").
    pub ultimate: bool,
    pub sigs: BTreeSet<Signature>,
    pub ca: Option<ContentAddress>,
    /// Determinate Nix's provenance (`crate::provenance`): unsigned JSON,
    /// carried on the wire only when the `provenance` feature is negotiated
    /// and never part of the signature fingerprint. `None` when unknown.
    pub provenance: Option<String>,
}

impl UnkeyedValidPathInfo {
    /// Info with only a NAR hash; every other field empty or zero.
    pub fn new(nar_hash: Hash) -> Self {
        Self {
            deriver: None,
            nar_hash,
            references: BTreeSet::new(),
            registration_time: 0,
            nar_size: 0,
            ultimate: false,
            sigs: BTreeSet::new(),
            ca: None,
            provenance: None,
        }
    }

    /// Upstream `Hash::dummy`: SHA-256 with an all-zero digest, used where
    /// the NAR hash is not known (e.g. serve protocol < 2.4).
    pub fn dummy_hash() -> Hash {
        zero_hash(HashAlgo::Sha256)
    }
}

fn zero_hash(algo: HashAlgo) -> Hash {
    match Hash::from_digest(algo, &vec![0u8; algo.size()]) {
        Some(h) => h,
        // `from_digest` only fails on a length mismatch, which can't happen.
        None => Hash::compute(algo, b""),
    }
}

/// Metadata of a store object (`ValidPathInfo`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValidPathInfo {
    pub path: StorePath,
    pub info: UnkeyedValidPathInfo,
}

impl ValidPathInfo {
    /// `ValidPathInfo::makeFromCA` for a content address with references:
    /// computes the path, sets `ca`, and the references (adding the path
    /// itself if `self_ref`).
    pub fn make_from_ca(
        store_dir: &StoreDir,
        name: &str,
        method: ContentAddressMethod,
        hash: Hash,
        others: BTreeSet<StorePath>,
        self_ref: bool,
        nar_hash: Hash,
    ) -> Result<Self, MakeStorePathError> {
        let path = store_dir.make_fixed_output_path(name, method, &hash, &others, self_ref)?;
        let mut info = UnkeyedValidPathInfo::new(nar_hash);
        info.references = others;
        if self_ref {
            info.references.insert(path.clone());
        }
        info.ca = Some(ContentAddress { method, hash });
        Ok(Self { path, info })
    }
}
