//! The orchestrator side of `ekabuild-reserve-1` (`docs/m7-design.md`
//! §5.2, M7d WP13): with `peer-reservations = on`, a build on an
//! ekabuildd builder that offers the feature first reserves a slot and
//! binds the build's session to it (`ReserveBind`), granted or still
//! queued, so the builder's weighted DRF order decides when it runs; a
//! queued build starts on the grant with no round trip in between. Daemon
//! placement picks one builder per job, so this is the single-candidate
//! case of §5.2; reserving on two near-tied builders and binding the
//! first grant (late binding) is
//! `ekabuild_sched::place::reserve::LateBinding`, measured in
//! `ekabuild-placesim fairshare` but not wired into placement (concern). A builder restart (`Refused{restarted}`) or an expired grant
//! means reserving again; any other refusal, or a builder without the
//! feature, means building unreserved, as before (stock ssh-ng builders:
//! their own `max-jobs` queues the surplus).
//!
//! The reservation is made on the job's connection right before the
//! build, after staging, so a grant is never held idle while inputs
//! move.

use std::time::Duration;

use ekabuild_sched::BuildJob;
use ekabuild_wire::client::{ClientError, WorkerClient};
use ekabuild_wire::error::WireError;
use ekabuild_wire::peer::{RESERVE_MAX_RESPONSE, ReserveAnswer, ReserveRequest, ReserveToken};
use ekabuild_wire::worker::Op;
use tokio::io::{AsyncRead, AsyncWrite};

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
        memory: 0,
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
