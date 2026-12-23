//! Placeholders for paths not known when a derivation is written.
//!
//! - [`hash_placeholder`]: a derivation's own output
//!   (`nix:src/libstore/derivations.cc` `hashPlaceholder`).
//! - [`DownstreamPlaceholder`]: an output of an input derivation whose
//!   path is unknown, a floating CA output or an output of a dynamic
//!   derivation (`nix:src/libstore/downstream-placeholder.cc`).

use crate::derived_path::SingleDerivedPath;
use crate::hash::{Hash, HashAlgo, HashFormat};
use crate::store_path::{StorePath, compress_hash};

use super::DerivationError;
use super::output::output_path_name;
use super::xp::{ExperimentalFeature, ExperimentalFeatures};

/// `hashPlaceholder`: `/` + nix32(sha256("nix-output:" + output)).
pub fn hash_placeholder(output_name: &str) -> String {
    let h = Hash::compute(
        HashAlgo::Sha256,
        format!("nix-output:{output_name}").as_bytes(),
    );
    format!("/{}", h.to_string_as(HashFormat::Nix32, false))
}

/// A placeholder for an output of an input derivation
/// (`DownstreamPlaceholder`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DownstreamPlaceholder {
    hash: Hash,
}

impl DownstreamPlaceholder {
    /// `/` + nix32 of the SHA-256.
    pub fn render(&self) -> String {
        format!("/{}", self.hash.to_string_as(HashFormat::Nix32, false))
    }

    /// `unknownCaOutput`: output `output_name` of the floating CA
    /// derivation `drv_path`. Requires `ca-derivations`.
    pub fn unknown_ca_output(
        drv_path: &StorePath,
        output_name: &str,
        xp: ExperimentalFeatures,
    ) -> Result<Self, DerivationError> {
        xp.require(ExperimentalFeature::CaDerivations, None)?;
        let drv_name = drv_path.name();
        let drv_name = &drv_name[..drv_name.len().saturating_sub(4)];
        let clear = format!(
            "nix-upstream-output:{}:{}",
            drv_path.hash_part(),
            output_path_name(drv_name, output_name)
        );
        Ok(Self {
            hash: Hash::compute(HashAlgo::Sha256, clear.as_bytes()),
        })
    }

    /// `unknownDerivation`: output `output_name` of the derivation that the
    /// placeholder `drv` stands for. Requires `dynamic-derivations`.
    pub fn unknown_derivation(
        drv: &DownstreamPlaceholder,
        output_name: &str,
        xp: ExperimentalFeatures,
    ) -> Result<Self, DerivationError> {
        xp.require(
            ExperimentalFeature::DynamicDerivations,
            Some(&format!(
                "placeholder for unknown derivation output '{output_name}'"
            )),
        )?;
        let compressed = compress_hash(drv.hash.digest(), 20);
        let clear = format!(
            "nix-computed-output:{}:{output_name}",
            crate::nix32::encode(&compressed)
        );
        Ok(Self {
            hash: Hash::compute(HashAlgo::Sha256, clear.as_bytes()),
        })
    }

    /// `fromSingleDerivedPathBuilt`, for `drv_path^output_name`.
    pub fn from_built(
        drv_path: &SingleDerivedPath,
        output_name: &str,
        xp: ExperimentalFeatures,
    ) -> Result<Self, DerivationError> {
        match drv_path {
            SingleDerivedPath::Opaque(p) => Self::unknown_ca_output(p, output_name, xp),
            SingleDerivedPath::Built { drv_path, output } => {
                Self::unknown_derivation(&Self::from_built(drv_path, output, xp)?, output_name, xp)
            }
        }
    }
}
