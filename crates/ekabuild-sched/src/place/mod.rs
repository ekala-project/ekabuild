//! Affinity placement (`docs/m5-design.md` §3; `research/orchestrator.md`
//! §3.4–3.5): path inventories, the cost model, the ready queue, the
//! decision log and the executor set. Plain data and arithmetic: every
//! transfer is an executor's.

mod cost;
mod inventory;
mod log;
mod machine;
mod plan;
mod queue;
mod set;

pub use cost::{
    Choice, Cost, CostInput, Ewma, ExecStats, KeepIntermediates, PlaceConfig, Scored, choose, cost,
};
pub use inventory::{Held, Holders, Observed, ObservedSource, PathInventory, PathMeta, Presence};
pub use log::Decision;
pub use machine::{Health, MachineSpec};
pub use plan::{StagePath, StageSource, StagingPlan};
pub use queue::{Load, QueueEntry, ReadyQueue};
pub use set::{ExecutorSet, Remotes};
pub(crate) use set::{MaterialiseError, PlaceJob};
