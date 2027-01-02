//! Affinity placement (`docs/m5-design.md` §3; `research/orchestrator.md`
//! §3.4–3.5): path inventories, the cost model, the ready queue, the
//! decision log and the executor set. Plain data and arithmetic: every
//! transfer is an executor's.

mod cost;
mod estimate;
pub mod hedge;
mod inventory;
mod log;
mod machine;
mod plan;
mod queue;
/// `ekabuild-reserve-1`'s builder-side grant table (M7d WP13).
pub mod reserve;
mod set;

pub use cost::{
    CHUNK_SAVING, CHUNK_SAVING_ABS, Choice, Cost, CostInput, DELAY_FLOOR, Ewma, ExecStats,
    KeepIntermediates, LoadCost, PSI_FLOOR, PlaceConfig, Scored, choose, choose_for,
    choose_guarded, cost, load_wait,
};
pub use estimate::{
    BuildRecord, DRV_RUNS, Estimate, EstimateSource, Estimates, FAMILY_RUNS, HistoryBook,
    HistoryKey, HistoryRows, MAX_EST, MIN_EST, MIN_SIZED, PNAME_RUNS, PastRun, SIZED_RUNS,
    estimate, family, memory_estimate, speed_reference, split_name,
};
pub use hedge::{HedgeBook, HedgeConfig, HedgeEnd, HedgeEvent, HedgeStats, HedgeWhy, Speculative};
pub use inventory::{
    ChunkSample, ChunkSamples, Held, Holders, MIN_SAMPLES, Observed, ObservedSource, PathInventory,
    PathMeta, Presence, SAMPLE_K, SampleEstimate, SampleKey, estimate_missing,
};
pub use log::Decision;
pub use machine::{Health, MachineSpec};
pub use plan::{StagePath, StageSource, StagingPlan};
pub use queue::{Load, QueueEntry, ReadyQueue};
pub use set::{ExecutorSet, Remotes};
pub(crate) use set::{HeldReservation, MaterialiseError, PlaceJob};
