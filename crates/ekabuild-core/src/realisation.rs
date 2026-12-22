//! Realisations ("build trace" entries) of derivation outputs.
//!
//! Mirrors upstream `nix:src/libstore/realisation.cc` (2.37, after the
//! switch from hash-modulo keys to `(drvPath, outputName)` keys).

use std::collections::BTreeSet;
use std::fmt;

use crate::signature::Signature;
use crate::store_path::StorePath;

/// Identifies one output of one derivation (`DrvOutput`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DrvOutput {
    pub drv_path: StorePath,
    pub output_name: String,
}

/// `<drvBaseName>^<output>` (`DrvOutput::to_string`).
impl fmt::Display for DrvOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}^{}", self.drv_path, self.output_name)
    }
}

/// The value of a realisation: where an output ended up, with signatures
/// (`UnkeyedRealisation`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UnkeyedRealisation {
    pub out_path: StorePath,
    pub signatures: BTreeSet<Signature>,
}

impl UnkeyedRealisation {
    /// An unsigned realisation.
    pub fn new(out_path: StorePath) -> Self {
        Self {
            out_path,
            signatures: BTreeSet::new(),
        }
    }
}

/// A realisation keyed by the output it realises (`Realisation`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Realisation {
    pub id: DrvOutput,
    pub value: UnkeyedRealisation,
}
