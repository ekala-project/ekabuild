//! What placement hands a remote executor (`docs/m5-design.md` §4.1).

use ekabuild_core::StorePath;

use crate::executor::ExecutorId;

/// Where a missing input comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageSource {
    /// The remote substitutes it itself (`builders-use-substitutes`).
    SelfSubstitute,
    /// Valid at home.
    Home,
    /// Valid only on another executor: relayed through home without
    /// registering it there.
    Relay(ExecutorId),
}

/// One path to make present on the executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagePath {
    pub path: StorePath,
    pub source: StageSource,
    /// NAR size, if known (0 otherwise).
    pub nar_size: u64,
}

/// The inputs a remote executor must make present before it builds,
/// references first. Built from the inventory, so it may list paths the
/// remote already has (staging re-queries) and may miss none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StagingPlan {
    /// The whole input closure.
    pub closure: Vec<StorePath>,
    /// The paths not known to be present, with their sources.
    pub missing: Vec<StagePath>,
}
