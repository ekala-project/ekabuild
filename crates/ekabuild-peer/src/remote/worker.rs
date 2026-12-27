//! `WorkerExecutor` (`docs/m5-design.md` §2.3): stock or ekabuild daemons
//! over the worker protocol (`ssh-ng://`, `unix://`, local stores).
//!
//! The build follows `build-remote.cc` (`nix:src/nix/build-remote/`):
//! - a remote that trusts us (or does not say, before 1.35), or any
//!   content-addressed derivation: `BuildDerivation` with the resolved
//!   derivation;
//! - an untrusted remote with an input-addressed derivation: the `.drv`
//!   closure is copied from home and built with
//!   `BuildPathsWithResults([drv^*])` (`build-remote.cc:392-401`), so the
//!   remote checks the inputs' signatures itself.
//!
//! The remote's log messages become [`BuildEvent`]s: `resBuildLogLine` is
//! `Log`, `resSetPhase` is `Phase`, `startActivity(actBuild)` is
//! `Started`, `STDERR_NEXT` a `msg` at error level (as `RemoteStore`
//! prints it).
//!
//! Determinate Nix's statuses 15 and 16 do not decode (`BuildResult
//! status`): 15 is reported as `OutputRejected`, 16 as `Lost(Running)`.

use std::collections::BTreeSet;
use std::sync::Arc;

use ekabuild_core::{
    BuildFailureStatus, BuildResult, DerivedPath, OutputsSpec, SingleDerivedPath, StorePath,
};
use ekabuild_sched::BuildJob;
use ekabuild_sched::executor::{BuildEvent, EventSink, Lost, LostAt};
use ekabuild_sched::place::{StagePath, StageSource, StagingPlan};
use ekabuild_wire::client::{ClientError, DiscardLogs};
use ekabuild_wire::daemon::{ActivityType, Field, ResultType, StderrMessage};
use ekabuild_wire::error::WireError;
use ekabuild_wire::worker::TrustedFlag;

use super::pool::{Client, RemoteConn};
use super::{
    Built, Core, RemoteMachine, misc_failure, remote_executor_impl, wire_derivation, wire_mode,
};

/// A machine driven over the worker protocol.
#[derive(Debug, Clone)]
pub struct WorkerExecutor {
    machine: RemoteMachine,
}

impl WorkerExecutor {
    pub(crate) fn from_machine(machine: RemoteMachine) -> Self {
        Self { machine }
    }

    pub fn machine(&self) -> &RemoteMachine {
        &self.machine
    }
}

remote_executor_impl!(WorkerExecutor);

/// `STDERR_*` messages of a build as [`BuildEvent`]s.
fn log_sink(events: EventSink, uri: String) -> impl FnMut(StderrMessage) + Send {
    move |m| match m {
        StderrMessage::StartActivity { ty, .. } if ty == ActivityType::BUILD => {
            events.send(BuildEvent::Started {
                machine: uri.clone(),
            });
        }
        StderrMessage::Result { ty, fields, .. } if ty == ResultType::BUILD_LOG_LINE => {
            if let Some(Field::String(s)) = fields.first() {
                let mut line = Vec::with_capacity(s.len() + 1);
                line.extend_from_slice(s.as_bytes());
                line.push(b'\n');
                events.log(line);
            }
        }
        StderrMessage::Result { ty, fields, .. } if ty == ResultType::SET_PHASE => {
            if let Some(Field::String(s)) = fields.first() {
                events.send(BuildEvent::Phase(s.clone()));
            }
        }
        StderrMessage::Next(s) => {
            let msg = serde_json::json!({"action": "msg", "level": 0, "msg": s.trim_end()});
            events.send(BuildEvent::Json(msg.to_string()));
        }
        _ => {}
    }
}

/// Before taking a job connection: for an untrusted remote and an
/// input-addressed derivation, copy the `.drv` closure from home.
pub(super) async fn prepare(
    core: &Arc<Core>,
    job: &BuildJob,
    events: &EventSink,
) -> Result<(), Lost> {
    let is_ca = job.drv.drv_type().is_ok_and(|t| t.is_ca());
    let mut trust = *core.remote_trust.lock();
    if trust.is_none() {
        // Learn it from a handshake.
        core.control.get().await?.release();
        trust = *core.remote_trust.lock();
    }
    if is_ca || trust != Some(Some(TrustedFlag::NotTrusted)) {
        return Ok(());
    }
    let closure = drv_closure(core, &job.drv_path)
        .await
        .map_err(|m| Lost::new(LostAt::Staging, m))?;
    let plan = StagingPlan {
        closure: closure.clone(),
        missing: closure
            .into_iter()
            .map(|path| StagePath {
                path,
                source: StageSource::Home,
                nar_size: 0,
            })
            .collect(),
    };
    super::stage::stage(core, &plan, events)
        .await
        .map(drop)
        .map_err(super::stage::StageError::into_lost)
}

/// Build `job` on `conn`.
pub(super) async fn build(
    core: &Arc<Core>,
    conn: &mut RemoteConn,
    job: &BuildJob,
    events: &EventSink,
) -> Result<BuildResult, Built> {
    let Client::Worker(c) = &mut conn.client else {
        return Err(Built::Failed(misc_failure(
            "internal error: a serve connection in a worker executor".into(),
        )));
    };
    let trusted = c.remote_trusts_us() != Some(TrustedFlag::NotTrusted);
    let is_ca = job.drv.drv_type().is_ok_and(|t| t.is_ca());
    let mode = wire_mode(job.mode);
    let drv_shown = core.store_dir.display(&job.drv_path);

    // A slot reservation first (M7d WP13), on this session.
    if core.settings.reservations && c.has_reserve() {
        let uri = core.uri.clone();
        let shown = drv_shown.clone();
        let queued = move |position: u64, eta_ms: u64| {
            tracing::debug!(
                "'{shown}' queued on '{uri}' at position {position} (about {:.1} s)",
                eta_ms as f64 / 1000.0
            );
        };
        // Late binding: placement already holds a grant here; bind it,
        // or reserve anew if it is gone (expired while inputs moved).
        let pre = match job.reservation {
            Some(t) => match super::reserve::bind_granted(c, t).await {
                Ok(super::reserve::Reserved::Unreserved(why)) => {
                    tracing::info!(
                        "the grant for '{drv_shown}' on '{}' is gone ({why}); reserving again",
                        core.uri
                    );
                    None
                }
                r => Some(r),
            },
            None => None,
        };
        let r = match pre {
            Some(r) => r,
            None => super::reserve::acquire(c, job, core.settings.reserve_ttl, queued).await,
        };
        match r {
            Ok(super::reserve::Reserved::Bound(t)) => {
                tracing::debug!(
                    "'{drv_shown}' bound to reservation {:x}/{} on '{}'",
                    t.epoch,
                    t.id,
                    core.uri
                );
            }
            Ok(super::reserve::Reserved::Unreserved(why)) => {
                tracing::info!(
                    "building '{drv_shown}' on '{}' without a reservation: {why}",
                    core.uri
                );
            }
            Err(e) if e.is_recoverable() => {
                tracing::info!(
                    "building '{drv_shown}' on '{}' without a reservation: {e}",
                    core.uri
                );
            }
            Err(e) => {
                return Err(Built::Lost(core.lost(
                    LostAt::Running,
                    Some(conn),
                    "reserving a slot on",
                    e,
                )));
            }
        }
    }

    c.set_log_sink(Box::new(log_sink(events.clone(), core.uri.clone())));
    let r = if trusted || is_ca {
        let drv = wire_derivation(&core.store_dir, &job.drv).map_err(|e| {
            Built::Failed(misc_failure(format!(
                "cannot send '{drv_shown}' to '{}': {e}",
                core.uri
            )))
        })?;
        c.build_derivation(&job.drv_path, &drv, mode).await
    } else {
        let target = DerivedPath::Built {
            drv_path: SingleDerivedPath::Opaque(job.drv_path.clone()),
            outputs: OutputsSpec::All,
        };
        if c.version().at_least(1, 34) {
            c.build_paths_with_results(std::slice::from_ref(&target), mode)
                .await
                .and_then(|mut v| {
                    v.pop().map(|k| k.result).ok_or_else(|| {
                        ClientError::Protocol("BuildPathsWithResults returned nothing".into())
                    })
                })
        } else {
            c.build_paths(std::slice::from_ref(&target), mode)
                .await
                .map(|()| {
                    BuildResult::success(ekabuild_core::build_result::BuildSuccessStatus::Built)
                })
        }
    };
    c.set_log_sink(Box::new(DiscardLogs));
    match r {
        Ok(res) => Ok(res),
        // A failure reported for the operation (an untrusted remote's
        // refusal, `BuildPaths` before 1.34).
        Err(ClientError::Remote(e)) => {
            Ok(BuildResult::failure(BuildFailureStatus::MiscFailure, e.msg))
        }
        Err(ClientError::Wire(WireError::InvalidTag {
            what: "BuildResult status",
            value: 15,
        })) => Ok(BuildResult::failure(
            BuildFailureStatus::OutputRejected,
            "the remote rejected an output (Determinate Nix status 15)",
        )),
        Err(
            e @ ClientError::Wire(WireError::InvalidTag {
                what: "BuildResult status",
                value: 16,
            }),
        ) => Err(Built::Lost(core.lost(
            LostAt::Running,
            Some(conn),
            "building on",
            e,
        ))),
        Err(e) if e.is_recoverable() => Err(Built::Failed(misc_failure(format!(
            "build of '{drv_shown}' on '{}' failed: {e}",
            core.uri
        )))),
        Err(e) => Err(Built::Lost(core.lost(
            LostAt::Running,
            Some(conn),
            "building on",
            e,
        ))),
    }
}

/// The closure of `drv` at home (references first).
async fn drv_closure(core: &Core, drv: &StorePath) -> Result<Vec<StorePath>, String> {
    let mut seen: BTreeSet<StorePath> = BTreeSet::new();
    let mut infos = std::collections::HashMap::new();
    let mut frontier = vec![drv.clone()];
    while !frontier.is_empty() {
        let got = core.home.path_infos(frontier.clone()).await?;
        let mut next = Vec::new();
        for p in frontier {
            let i = got.get(&p).ok_or_else(|| {
                format!(
                    "'{}' is not valid at {}",
                    core.store_dir.display(&p),
                    core.home.name()
                )
            })?;
            seen.insert(p.clone());
            for r in &i.references {
                if !seen.contains(r) && !next.contains(r) {
                    next.push(r.clone());
                }
            }
            infos.insert(p, i.references.clone());
        }
        next.retain(|p| !seen.contains(p));
        frontier = next;
    }
    let all: Vec<StorePath> = seen.into_iter().collect();
    Ok(super::topo_sort(&all, |p| {
        infos
            .get(p)
            .map(|r| r.iter().cloned().collect())
            .unwrap_or_default()
    }))
}
