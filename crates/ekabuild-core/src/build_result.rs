//! Results of building or substituting a derived path.
//!
//! Mirrors upstream `nix:src/libstore/include/nix/store/build-result.hh`.

use std::collections::BTreeMap;

use crate::derived_path::DerivedPath;
use crate::realisation::UnkeyedRealisation;

/// Success statuses (`BuildResultSuccessStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BuildSuccessStatus {
    Built,
    Substituted,
    AlreadyValid,
    ResolvesToAlreadyValid,
}

/// Failure statuses (`BuildResultFailureStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BuildFailureStatus {
    PermanentFailure,
    InputRejected,
    OutputRejected,
    TransientFailure,
    CachedFailure,
    TimedOut,
    MiscFailure,
    DependencyFailed,
    LogLimitExceeded,
    NotDeterministic,
    NoSubstituters,
    /// A kind of `OutputRejected` the protocols don't know; it is sent as
    /// `OutputRejected`.
    HashMismatch,
}

/// Either kind of status (`BuildResultStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BuildStatus {
    Success(BuildSuccessStatus),
    Failure(BuildFailureStatus),
}

/// A successful build: the outputs it produced.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BuildSuccess {
    pub status: BuildSuccessStatus,
    /// Output name to realisation.
    pub built_outputs: BTreeMap<String, UnkeyedRealisation>,
}

/// A failed build (`BuildError` as used in `BuildResult::inner`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BuildFailure {
    pub status: BuildFailureStatus,
    pub msg: String,
    /// If `times_built > 1`, whether some builds did not produce the same
    /// result.
    pub is_non_deterministic: bool,
}

/// Success or failure.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BuildOutcome {
    Success(BuildSuccess),
    Failure(BuildFailure),
}

/// Timing information (`BuildTimings`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct BuildTimings {
    /// How many times the derivation was built.
    pub times_built: u32,
    /// Start and stop time, seconds since the epoch.
    pub start_time: i64,
    pub stop_time: i64,
    /// CPU time in microseconds, if known.
    pub cpu_user: Option<i64>,
    pub cpu_system: Option<i64>,
}

/// The result of building a derived path (`BuildResult`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BuildResult {
    pub outcome: BuildOutcome,
    pub timings: BuildTimings,
}

impl BuildResult {
    /// A success with no outputs and default timings.
    pub fn success(status: BuildSuccessStatus) -> Self {
        Self {
            outcome: BuildOutcome::Success(BuildSuccess {
                status,
                built_outputs: BTreeMap::new(),
            }),
            timings: BuildTimings::default(),
        }
    }

    /// A failure with default timings.
    pub fn failure(status: BuildFailureStatus, msg: impl Into<String>) -> Self {
        Self {
            outcome: BuildOutcome::Failure(BuildFailure {
                status,
                msg: msg.into(),
                is_non_deterministic: false,
            }),
            timings: BuildTimings::default(),
        }
    }

    /// The status of either outcome.
    pub fn status(&self) -> BuildStatus {
        match &self.outcome {
            BuildOutcome::Success(s) => BuildStatus::Success(s.status),
            BuildOutcome::Failure(f) => BuildStatus::Failure(f.status),
        }
    }
}

/// A build result together with the path it is for (`KeyedBuildResult`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyedBuildResult {
    pub path: DerivedPath,
    pub result: BuildResult,
}
