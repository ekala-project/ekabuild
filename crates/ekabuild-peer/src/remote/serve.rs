//! `ServeExecutor` (`docs/m5-design.md` §2.5): `ssh://` machines through
//! `nix-store --serve --write`, as `LegacySSHStore` drives them
//! (`nix:src/libstore/legacy-ssh-store.cc`).
//!
//! The serve protocol has no error channel, no activities and no trust
//! query: the remote is assumed to trust us (`build-remote.cc:334-340`),
//! the build log is the child's stderr (upstream's `log-fd`), forwarded as
//! `Log` events while a build runs, and a failing server's message is the
//! tail of that stderr. Pins use `QueryValidPaths` with `lock`, which
//! roots the paths for the connection's lifetime.

use std::sync::Arc;

use ekabuild_core::BuildResult;
use ekabuild_sched::BuildJob;
use ekabuild_sched::executor::{BuildEvent, EventSink, LostAt};
use ekabuild_wire::serve::BuildOptions;

use super::pool::{Client, RemoteConn};
use super::{Built, Core, RemoteMachine, misc_failure, remote_executor_impl, wire_derivation};

/// A machine driven over the serve protocol.
#[derive(Debug, Clone)]
pub struct ServeExecutor {
    machine: RemoteMachine,
}

impl ServeExecutor {
    pub(crate) fn from_machine(machine: RemoteMachine) -> Self {
        Self { machine }
    }

    pub fn machine(&self) -> &RemoteMachine {
        &self.machine
    }
}

remote_executor_impl!(ServeExecutor);

/// What a remote build takes from the requesting client's settings, as
/// the job's [`JobContext`](ekabuild_sched::JobContext) (the daemon puts
/// it there; without one, the defaults apply).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemoteJobOptions {
    /// `--keep-failed`: sent to `ssh://` remotes (serve ≥ 2.7
    /// `BuildOptions`), as upstream's `LegacySSHStore` does; the worker
    /// protocol's `BuildDerivation` has no such field.
    pub keep_failed: bool,
}

/// Build `job` on `conn`. Timeouts and the log limit are the scheduler's
/// (it drops the connection), so none are sent.
pub(super) async fn build(
    core: &Arc<Core>,
    conn: &mut RemoteConn,
    job: &BuildJob,
    events: &EventSink,
) -> Result<BuildResult, Built> {
    let drv = wire_derivation(&core.store_dir, &job.drv).map_err(|e| {
        Built::Failed(misc_failure(format!(
            "cannot send '{}' to '{}': {e}",
            core.store_dir.display(&job.drv_path),
            core.uri
        )))
    })?;
    let options = BuildOptions {
        max_silent_time: 0,
        build_timeout: 0,
        max_log_size: 0,
        nr_repeats: 0,
        enforce_determinism: false,
        keep_failed: job
            .context
            .as_ref()
            .and_then(|c| c.get::<RemoteJobOptions>())
            .is_some_and(|o| o.keep_failed),
    };
    let Client::Serve(c) = &mut conn.client else {
        return Err(Built::Failed(misc_failure(
            "internal error: a worker connection in a serve executor".into(),
        )));
    };
    events.send(BuildEvent::Started {
        machine: core.uri.clone(),
    });
    conn.link.stderr.forward(Some(events.clone()));
    let r = c.build_derivation(&job.drv_path, &drv, &options).await;
    conn.link.stderr.forward(None);
    match r {
        Ok(res) => Ok(res),
        Err(e) => Err(Built::Lost(core.lost(
            LostAt::Running,
            Some(conn),
            "building on",
            e,
        ))),
    }
}
