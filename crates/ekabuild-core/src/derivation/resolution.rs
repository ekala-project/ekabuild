//! Resolution: turn a derivation's input derivation outputs into store
//! paths, giving a [`BasicDerivation`].
//!
//! Mirrors `nix:src/libstore/derivation/resolution.cc:24-125`.

use std::collections::{BTreeMap, BTreeSet};

use crate::derived_path::SingleDerivedPath;
use crate::store_path::{StoreDir, StorePath};

use super::masked::fill_in_output_paths_basic;
use super::output::DerivationType;
use super::placeholder::DownstreamPlaceholder;
use super::xp::ExperimentalFeatures;
use super::{BasicDerivation, Derivation, DerivationError};

/// `unresolve`: a basic derivation as a full one with only sources.
pub fn unresolve(drv: &BasicDerivation) -> Derivation {
    drv.clone().map_inputs(|srcs| super::DerivationInputs {
        srcs,
        drvs: BTreeMap::new(),
    })
}

/// `shouldResolve`: whether the derivation must (or, for fixed outputs
/// with `ca-derivations`, may usefully) be resolved before building.
pub fn should_resolve(drv: &Derivation, xp: ExperimentalFeatures) -> Result<bool, DerivationError> {
    if drv.inputs.drvs.is_empty() {
        return Ok(false);
    }
    let needs = match drv.drv_type()? {
        DerivationType::InputAddressed { deferred } => deferred,
        DerivationType::ContentAddressed { fixed, .. } => !fixed || xp.ca_derivations,
        DerivationType::Impure => true,
    };
    Ok(needs || drv.has_dynamic_drv_dep())
}

/// `tryResolve`: look up every built input with `query(drv_path, output)`;
/// `None` if any is unknown. With `ca-derivations`, downstream
/// placeholders are rewritten to the resolved paths. Output paths are then
/// filled in. Returns the derivation and any warnings.
pub fn try_resolve(
    drv: &Derivation,
    store_dir: &StoreDir,
    xp: ExperimentalFeatures,
    mut query: impl FnMut(&SingleDerivedPath, &str) -> Option<StorePath>,
) -> Result<Option<(BasicDerivation, Vec<String>)>, DerivationError> {
    let mut resolved = BTreeSet::new();
    let mut rewrites = BTreeMap::new();
    for input in drv.inputs.to_set() {
        match &input {
            SingleDerivedPath::Opaque(p) => {
                resolved.insert(p.clone());
            }
            SingleDerivedPath::Built { drv_path, output } => {
                let Some(actual) = query(drv_path, output) else {
                    return Ok(None);
                };
                if xp.ca_derivations {
                    let placeholder = DownstreamPlaceholder::from_built(drv_path, output, xp)?;
                    rewrites
                        .entry(placeholder.render())
                        .or_insert_with(|| store_dir.display(&actual));
                }
                resolved.insert(actual);
            }
        }
    }
    let mut result: BasicDerivation = drv.clone().map_inputs(|_| resolved);
    result.apply_rewrites(&rewrites)?;
    let warnings = fill_in_output_paths_basic(store_dir, &mut result, xp)?;
    Ok(Some((result, warnings)))
}
