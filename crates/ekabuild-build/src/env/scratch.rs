//! Scratch output paths and `inputRewrites`.
//!
//! Mirrors the output loop of `UnixDerivationBuilderImpl::prepareBuild`
//! and `makeFallbackPath` (`nix:src/libstore/unix/build/unix-derivation-builder.cc:276-331,1002-1024`).

use std::collections::BTreeMap;

use ekabuild_core::derivation::{hash_placeholder, output_path_name};
use ekabuild_core::hash::Hash;
use ekabuild_core::path_info::UnkeyedValidPathInfo;
use ekabuild_core::store_path::{StoreDir, StorePath, StorePathError};

/// `PathStatus` of a statically known output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathStatus {
    Absent,
    /// Present on disk but not valid (or, when repairing, corrupt).
    Corrupt,
    Valid,
}

/// `InitialOutputStatus`: an output whose final path is known in advance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownOutput {
    pub path: StorePath,
    pub status: PathStatus,
}

impl KnownOutput {
    pub fn is_valid(&self) -> bool {
        self.status == PathStatus::Valid
    }

    pub fn is_present(&self) -> bool {
        matches!(self.status, PathStatus::Corrupt | PathStatus::Valid)
    }
}

/// Where the outputs are built and how their names are rewritten.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScratchOutputs {
    /// Output name → the path the builder writes (`scratchOutputs`).
    pub scratch: BTreeMap<String, StorePath>,
    /// `inputRewrites`: each output's placeholder → its scratch path, and
    /// for a redirected output, final hash part → scratch hash part.
    pub input_rewrites: BTreeMap<String, String>,
    /// Final path → scratch path, for outputs built elsewhere
    /// (`redirectedOutputs`). The caller deletes each scratch path before
    /// the build, as upstream does.
    pub redirected: BTreeMap<StorePath, StorePath>,
}

/// `makeFallbackPath(outputName)`: the scratch path of an output whose
/// path is not known yet (floating CA, impure, deferred).
pub fn make_fallback_path_for_output(
    store_dir: &StoreDir,
    drv_path: &StorePath,
    drv_name: &str,
    output_name: &str,
) -> Result<StorePath, StorePathError> {
    store_dir.make_store_path(
        &format!("rewrite:{}:name:{output_name}", drv_path.base_name()),
        &zero_sha256(),
        &output_path_name(drv_name, output_name),
    )
}

/// `makeFallbackPath(path)`: a scratch path for a known output that
/// cannot be built in place.
pub fn make_fallback_path(
    store_dir: &StoreDir,
    drv_path: &StorePath,
    path: &StorePath,
) -> Result<StorePath, StorePathError> {
    store_dir.make_store_path(
        &format!("rewrite:{}:{}", drv_path.base_name(), path.base_name()),
        &zero_sha256(),
        path.name(),
    )
}

/// `Hash(HashAlgorithm::SHA256)`: all zeroes.
fn zero_sha256() -> Hash {
    UnkeyedValidPathInfo::dummy_hash()
}

impl ScratchOutputs {
    /// Choose the scratch path of each output.
    ///
    /// `initial_outputs` maps every output to its known final path, if
    /// any. `needs_hash_rewrite` is true for builds without a private
    /// store view (unsandboxed): there a present output cannot be
    /// overwritten. `repair` is `bmRepair`.
    pub fn new(
        store_dir: &StoreDir,
        drv_path: &StorePath,
        drv_name: &str,
        initial_outputs: &BTreeMap<String, Option<KnownOutput>>,
        needs_hash_rewrite: bool,
        repair: bool,
    ) -> Result<Self, StorePathError> {
        let mut res = Self::default();
        for (output_name, known) in initial_outputs {
            let scratch = match known {
                None => make_fallback_path_for_output(store_dir, drv_path, drv_name, output_name)?,
                Some(k) if !needs_hash_rewrite || !k.is_present() => k.path.clone(),
                Some(k) if !repair && !k.is_valid() => k.path.clone(),
                Some(k) => make_fallback_path(store_dir, drv_path, &k.path)?,
            };
            res.input_rewrites
                .insert(hash_placeholder(output_name), store_dir.display(&scratch));
            res.scratch.insert(output_name.clone(), scratch.clone());
            let Some(k) = known else { continue };
            if k.path == scratch {
                continue;
            }
            res.input_rewrites.insert(
                k.path.hash_part().to_owned(),
                scratch.hash_part().to_owned(),
            );
            res.redirected.insert(k.path.clone(), scratch);
        }
        Ok(res)
    }
}
