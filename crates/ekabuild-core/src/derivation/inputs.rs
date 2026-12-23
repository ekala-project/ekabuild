//! The inputs of a full derivation.
//!
//! Mirrors `nix:src/libstore/derivation/full-inputs.cc`: sources plus a
//! `DerivedPathMap` of input derivations, where a node may have dynamic
//! children (`drv^out^out2`, dynamic derivations).

use std::collections::{BTreeMap, BTreeSet};

use crate::derived_path::SingleDerivedPath;
use crate::store_path::StorePath;

use super::DerivationError;

/// The outputs taken from one input derivation, and (dynamic derivations
/// only) the outputs taken from derivations that are its outputs
/// (`DerivedPathMap<StringSet>::ChildNode`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InputNode {
    pub outputs: BTreeSet<String>,
    pub dynamic_outputs: BTreeMap<String, InputNode>,
}

impl InputNode {
    /// A node taking just these outputs.
    pub fn outputs<I, S>(outputs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            outputs: outputs.into_iter().map(Into::into).collect(),
            dynamic_outputs: BTreeMap::new(),
        }
    }

    /// No outputs at all, which ATerm and JSON reject.
    pub fn is_empty(&self) -> bool {
        self.outputs.is_empty() && self.dynamic_outputs.is_empty()
    }
}

/// Inputs of a full derivation (`FullInputs`): sources and input derivations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct DerivationInputs {
    /// `inputSrcs`.
    pub srcs: BTreeSet<StorePath>,
    /// `inputDrvs`, keyed by `.drv` path.
    pub drvs: BTreeMap<StorePath, InputNode>,
}

impl DerivationInputs {
    /// Whether any input is an output of a dynamic derivation
    /// (`hasDynamicDrvDep`).
    pub fn has_dynamic_drv_dep(&self) -> bool {
        self.drvs.values().any(|n| !n.dynamic_outputs.is_empty())
    }

    /// Every input as a deriving path (`FullInputs::toSet`).
    pub fn to_set(&self) -> BTreeSet<SingleDerivedPath> {
        fn add(res: &mut BTreeSet<SingleDerivedPath>, drv: &SingleDerivedPath, node: &InputNode) {
            for o in &node.outputs {
                res.insert(SingleDerivedPath::Built {
                    drv_path: Box::new(drv.clone()),
                    output: o.clone(),
                });
            }
            for (o, child) in &node.dynamic_outputs {
                let next = SingleDerivedPath::Built {
                    drv_path: Box::new(drv.clone()),
                    output: o.clone(),
                };
                add(res, &next, child);
            }
        }
        let mut res: BTreeSet<SingleDerivedPath> = self
            .srcs
            .iter()
            .cloned()
            .map(SingleDerivedPath::Opaque)
            .collect();
        for (p, node) in &self.drvs {
            add(&mut res, &SingleDerivedPath::Opaque(p.clone()), node);
        }
        res
    }

    /// The inverse of [`Self::to_set`] (`FullInputs::fromSet`). A built
    /// input's innermost path must be a derivation.
    pub fn from_set<'a>(
        inputs: impl IntoIterator<Item = &'a SingleDerivedPath>,
    ) -> Result<Self, DerivationError> {
        fn node_for<'m>(
            res: &'m mut BTreeMap<StorePath, InputNode>,
            path: &SingleDerivedPath,
        ) -> Result<&'m mut InputNode, DerivationError> {
            match path {
                SingleDerivedPath::Opaque(p) => {
                    require_derivation(p)?;
                    Ok(res.entry(p.clone()).or_default())
                }
                SingleDerivedPath::Built { drv_path, output } => Ok(node_for(res, drv_path)?
                    .dynamic_outputs
                    .entry(output.clone())
                    .or_default()),
            }
        }
        let mut res = Self::default();
        for input in inputs {
            match input {
                SingleDerivedPath::Opaque(p) => {
                    res.srcs.insert(p.clone());
                }
                SingleDerivedPath::Built { drv_path, output } => {
                    node_for(&mut res.drvs, drv_path)?
                        .outputs
                        .insert(output.clone());
                }
            }
        }
        Ok(res)
    }

    /// The store paths a `.drv` file refers to: the sources and the input
    /// derivations (`infoForDerivation`; outputs are not references).
    pub fn references(&self) -> BTreeSet<StorePath> {
        self.srcs.iter().chain(self.drvs.keys()).cloned().collect()
    }
}

/// `StorePath::requireDerivation`.
pub(crate) fn require_derivation(p: &StorePath) -> Result<(), DerivationError> {
    if p.is_derivation() {
        Ok(())
    } else {
        Err(DerivationError::Format(format!(
            "store path '{p}' is not a valid derivation path"
        )))
    }
}

/// Inputs of a masked derivation (`masked::HashInputs`): input derivations
/// are named by their masked hash (SHA-256) instead of their path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct MaskedInputs {
    pub srcs: BTreeSet<StorePath>,
    pub drvs: BTreeMap<crate::hash::Hash, BTreeSet<String>>,
}
