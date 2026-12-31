//! The orchestrator side of `ekabuild-reserve-1` (`docs/m7-design.md`
//! §5.2, M7d WP13): with `peer-reservations = on`, a build on an
//! ekabuildd builder that offers the feature first reserves a slot and
//! binds the build's session to it (`ReserveBind`), granted or still
//! queued, so the builder's weighted DRF order decides when it runs; a
//! queued build starts on the grant with no round trip in between: the
//! single-candidate case of §5.2. When the best two builders near-tie,
//! placement (`ExecutorSet::late_bind`, concern 225) reserves on both
//! ([`reserve_until_granted`]), takes the first grant and cancels the
//! other; the build then binds the granted token ([`bind_granted`]). A
//! builder restart (`Refused{restarted}`) or an expired grant
//! means reserving again; any other refusal, or a builder without the
//! feature, means building unreserved, as before (stock ssh-ng builders:
//! their own `max-jobs` queues the surplus).
//!
//! The reservation is made on the job's connection right before the
//! build, after staging, so a grant is never held idle while inputs
//! move.

use std::sync::Arc;
use std::time::Duration;

use ekabuild_sched::BuildJob;
use ekabuild_sched::executor::{JobShape, Lost, LostAt, ReservationToken};
use ekabuild_wire::client::{ClientError, WorkerClient};
use ekabuild_wire::error::WireError;
use ekabuild_wire::peer::{
    RESERVE_MAX_RESPONSE, ReserveAnswer, ReserveRequest, ReserveStatusReport, ReserveStatusRequest,
    ReserveToken,
};
use ekabuild_wire::worker::Op;
use tokio::io::{AsyncRead, AsyncWrite};

use super::Core;
use super::pool::Client;

/// How long one `ReserveStatus` of a queued late-binding reservation
/// waits on the builder: it returns at once on a grant, and the control
/// connection it holds is free again in between.
const STATUS_WAIT: Duration = Duration::from_millis(250);

/// Reservations made for one build before giving up (each refusal for a
/// restart or an expiry costs one).
const ATTEMPTS: usize = 4;

/// What became of a build's reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reserved {
    /// The session's next build is bound to this grant.
    Bound(ReserveToken),
    /// Build unreserved (the builder refused, or kept expiring it).
    Unreserved(String),
}

fn decode<T>(r: Result<T, WireError>) -> Result<T, ClientError> {
    r.map_err(ClientError::Wire)
}

/// The reservation request for `job`.
fn request(job: &BuildJob, ttl: Duration) -> ReserveRequest {
    ReserveRequest {
        system: String::from_utf8_lossy(&job.drv.platform).into_owned(),
        features: job
            .options
            .required_system_features
            .iter()
            .cloned()
            .collect(),
        cpus: 0,
        // The build history's peak, if known (concern 227).
        memory: job.peak_mem.unwrap_or(0),
        est_ms: 0,
        // Over iroh the builder knows who we are; over ssh the builder
        // treats us as one of its local orchestrators.
        orchestrator: String::new(),
        ttl_ms: u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX),
    }
}

/// Reserve a slot for `job` on `c`'s builder and bind the session's next
/// build to it: at once if granted, else when granted (the build then
/// waits on the builder). Errors are the connection's (a refusal is
/// [`Reserved::Unreserved`]).
pub(crate) async fn acquire<R, W>(
    c: &mut WorkerClient<R, W>,
    job: &BuildJob,
    ttl: Duration,
    on_queued: impl Fn(u64, u64),
) -> Result<Reserved, ClientError>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let req = request(job, ttl).encode();
    let mut last = String::new();
    for _ in 0..ATTEMPTS {
        let b = c
            .private_call(Op::ReserveSlot, &req, RESERVE_MAX_RESPONSE)
            .await?;
        let token = match decode(ReserveAnswer::decode(&b))? {
            ReserveAnswer::Granted { token, .. }
            | ReserveAnswer::Bound { token }
            | ReserveAnswer::Queued { token, .. } => token,
            ReserveAnswer::Refused { reason, message } => {
                last = format!("{} ({message})", reason.as_str());
                if reason.retry() {
                    continue;
                }
                return Ok(Reserved::Unreserved(last));
            }
        };
        let b = c
            .private_call(Op::ReserveBind, &token.encode(), RESERVE_MAX_RESPONSE)
            .await?;
        match decode(ReserveAnswer::decode(&b))? {
            ReserveAnswer::Bound { token } | ReserveAnswer::Granted { token, .. } => {
                return Ok(Reserved::Bound(token));
            }
            ReserveAnswer::Queued {
                token,
                position,
                eta_ms,
            } => {
                on_queued(position, eta_ms);
                return Ok(Reserved::Bound(token));
            }
            ReserveAnswer::Refused { reason, message } => {
                last = format!("{} ({message})", reason.as_str());
                if !reason.retry() {
                    return Ok(Reserved::Unreserved(last));
                }
            }
        }
    }
    Ok(Reserved::Unreserved(format!(
        "gave up after {ATTEMPTS} reservations: {last}"
    )))
}

/// The sched token of a wire token.
pub(crate) fn sched_token(t: ReserveToken) -> ReservationToken {
    ReservationToken {
        epoch: t.epoch,
        id: t.id,
    }
}

fn wire_token(t: ReservationToken) -> ReserveToken {
    ReserveToken {
        epoch: t.epoch,
        id: t.id,
    }
}

/// Whether `core`'s machine takes part in late binding: reservations on
/// and an `ekabuild://` peer (over ssh-ng every orchestrator counts as
/// the builder's `local` one, concern 227).
pub(crate) fn late_binding_capable(core: &Core) -> bool {
    core.settings.reservations
        && core.endpoint.protocol == super::ssh::Protocol::Worker
        && matches!(core.endpoint.transport, super::ssh::Transport::Iroh { .. })
}

/// One reservation op on a connection of the machine's reservation pool:
/// the answer, or `None` when the machine does not negotiate
/// `ekabuild-reserve-1`.
async fn control_call(core: &Arc<Core>, op: Op, body: &[u8]) -> Result<Option<Vec<u8>>, Lost> {
    let mut conn = core.reserve.get().await?;
    let r = match &mut conn.client {
        Client::Worker(c) if c.has_reserve() => {
            Some(c.private_call(op, body, RESERVE_MAX_RESPONSE).await)
        }
        _ => None,
    };
    match r {
        None => {
            conn.release();
            Ok(None)
        }
        Some(Ok(b)) => {
            conn.release();
            Ok(Some(b))
        }
        Some(Err(e)) => Err(core.lost(LostAt::Connect, Some(&conn), "reserving a slot on", e)),
    }
}

/// Late binding (`docs/m7-design.md` §5.2, concern 225): reserve a slot
/// for a job of `shape` on `core`'s machine and wait until it is granted,
/// without binding it. `None` when the machine refused it (or does not
/// take reservations).
///
/// The exchange runs in a task of its own, so that dropping this future
/// (the job bound elsewhere) never cuts a `ReserveSlot` whose answer is
/// still on its way: the task notices the job is gone after its current
/// call and cancels what it holds, queued or granted. (Cut mid-call, a
/// queued reservation would stay on the builder until its ttl and could
/// be granted there meanwhile, holding a slot idle.)
pub(crate) async fn reserve_until_granted(
    core: Arc<Core>,
    shape: JobShape,
) -> Result<Option<ReservationToken>, Lost> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let r = reserve_task(&core, &shape, &tx).await;
        if let Err(Ok(Some(t))) = tx.send(r) {
            // Granted after the job went elsewhere.
            cancel(&core, t);
        }
    });
    rx.await
        .unwrap_or_else(|_| Err(Lost::new(LostAt::Connect, "reserving a slot: task ended")))
}

type Waiter = tokio::sync::oneshot::Sender<Result<Option<ReservationToken>, Lost>>;

async fn reserve_task(
    core: &Arc<Core>,
    shape: &JobShape,
    waiter: &Waiter,
) -> Result<Option<ReservationToken>, Lost> {
    let req = ReserveRequest {
        system: shape.system.clone(),
        features: shape.required_features.iter().cloned().collect(),
        cpus: 0,
        memory: shape.peak_mem.unwrap_or(0),
        est_ms: shape
            .est
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        orchestrator: String::new(),
        ttl_ms: u64::try_from(core.settings.reserve_ttl.as_millis()).unwrap_or(u64::MAX),
    }
    .encode();
    let bad = |e: WireError| Lost::new(LostAt::Connect, format!("reserving a slot: {e}"));
    for _ in 0..ATTEMPTS {
        if waiter.is_closed() {
            return Ok(None);
        }
        let Some(b) = control_call(core, Op::ReserveSlot, &req).await? else {
            return Ok(None);
        };
        let token = match ReserveAnswer::decode(&b).map_err(bad)? {
            ReserveAnswer::Granted { token, .. } => return Ok(Some(sched_token(token))),
            ReserveAnswer::Queued { token, .. } => token,
            ReserveAnswer::Bound { .. } => return Ok(None),
            ReserveAnswer::Refused { reason, .. } => {
                if reason.retry() {
                    continue;
                }
                return Ok(None);
            }
        };
        let status = ReserveStatusRequest {
            token: Some(token),
            wait_ms: u64::try_from(STATUS_WAIT.as_millis()).unwrap_or(250),
        }
        .encode();
        loop {
            if waiter.is_closed() {
                cancel(core, sched_token(token));
                return Ok(None);
            }
            let b = match control_call(core, Op::ReserveStatus, &status).await {
                Ok(Some(b)) => b,
                Ok(None) => return Ok(None),
                Err(l) => {
                    cancel(core, sched_token(token));
                    return Err(l);
                }
            };
            match ReserveStatusReport::decode(&b).map_err(bad)?.answer {
                Some(ReserveAnswer::Queued { .. }) => continue,
                Some(ReserveAnswer::Granted { token, .. }) => {
                    return Ok(Some(sched_token(token)));
                }
                Some(ReserveAnswer::Refused { reason, .. }) if reason.retry() => break,
                _ => return Ok(None),
            }
        }
    }
    Ok(None)
}

/// Give back a reservation the job did not bind, in the background
/// (`ReserveCancel`; an unused grant would also expire after its ttl).
pub(crate) fn cancel(core: &Arc<Core>, token: ReservationToken) {
    let Ok(h) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let core = Arc::clone(core);
    h.spawn(async move {
        let body = wire_token(token).encode();
        match control_call(&core, Op::ReserveCancel, &body).await {
            Ok(_) => tracing::debug!(
                "cancelled reservation {:x}/{} on '{}'",
                token.epoch,
                token.id,
                core.uri
            ),
            Err(l) => tracing::debug!(
                "cancelling reservation {:x}/{}: {}",
                token.epoch,
                token.id,
                l.reason
            ),
        }
    });
}

/// Bind the session's next build to `token`, granted to this orchestrator
/// by late binding. A refusal (the grant expired, the builder restarted)
/// is [`Reserved::Unreserved`]: the caller reserves anew.
pub(crate) async fn bind_granted<R, W>(
    c: &mut WorkerClient<R, W>,
    token: ReservationToken,
) -> Result<Reserved, ClientError>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let b = c
        .private_call(
            Op::ReserveBind,
            &wire_token(token).encode(),
            RESERVE_MAX_RESPONSE,
        )
        .await?;
    Ok(match decode(ReserveAnswer::decode(&b))? {
        ReserveAnswer::Bound { token }
        | ReserveAnswer::Granted { token, .. }
        | ReserveAnswer::Queued { token, .. } => Reserved::Bound(token),
        ReserveAnswer::Refused { reason, message } => {
            Reserved::Unreserved(format!("{} ({message})", reason.as_str()))
        }
    })
}
