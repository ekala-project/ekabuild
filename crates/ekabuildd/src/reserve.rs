//! The builder side of `ekabuild-reserve-1` (`docs/m7-design.md` §5.2,
//! M7d WP13): slot reservations from orchestrators, admitted by the
//! weighted DRF grant table of [`ekabuild_sched::place::reserve`].
//!
//! Only with `peer-reservations = on` (the feature is not offered
//! otherwise, and peers' builds are admitted as before).
//!
//! - `ReserveSlot` queues a reservation for the caller's orchestrator id
//!   (over iroh the authenticated node id; a trusted session's stated id),
//!   weighted by `peer-share`. `ReserveStatus` reports it, waiting up to
//!   its `wait_ms` for it to leave the queue (and keeping it queued), plus
//!   the per-orchestrator shares. `ReserveCancel` withdraws it.
//! - `ReserveBind` binds the session's next build to a reservation: a
//!   grant (late binding: the orchestrator chose this builder when the
//!   grant came), or a queued one, which then starts as soon as the DRF
//!   order grants it, with no round trip in between (single-candidate
//!   reservations). The slot stays held until that build ends, or the
//!   session ends without one. The build waits on the builder while its
//!   reservation is queued (and keeps it alive).
//! - A peer build on a session without a bound reservation reserves
//!   implicitly, bound when granted, so orchestrators that do not reserve
//!   still go through the fair-share order.
//! - Local clients keep strict priority: grants never use the slots local
//!   builds hold (the pool's slots in use minus bound reservations), nor
//!   `local-reserved-slots`.
//! - The table lives in memory and its epoch is random per start: after a
//!   restart, old tokens are refused with `Refused{restarted}`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ekabuild_sched::place::reserve::{
    Capacity, Demand, DrfConfig, DrfQueue, Refusal, State, Token,
};
use ekabuild_wire::cas::Reader;
use ekabuild_wire::daemon::{OpError, Payload};
use ekabuild_wire::peer::{
    OrchestratorShare, RefuseReason, ReserveAnswer, ReserveRequest, ReserveStatusReport,
    ReserveStatusRequest, ReserveToken,
};
use ekabuild_wire::worker::Op;
use tokio::sync::Notify;
use tokio::time::Instant;

use ekabuild_core::StorePath;

use crate::peer_auth::PeerSession;
use crate::state::{Daemon, lock, op_err};

/// The orchestrator id of trusted sessions that state none.
const LOCAL_ORCHESTRATOR: &str = "local";
/// The longest a `ReserveStatus` waits.
const MAX_WAIT: Duration = Duration::from_secs(30);
/// How often a waiter re-checks without a wake-up (expiries, local load).
const POLL: Duration = Duration::from_millis(100);
/// `est` of a reservation that states none, before the table has seen a
/// bound slot released (M5's `R`; then [`DrfQueue::typical_hold`]).
const DEFAULT_EST: Duration = Duration::from_secs(60);

/// Whether this daemon takes reservations.
pub(crate) fn enabled(d: &Daemon) -> bool {
    d.settings.peer.reservations
}

/// Whether `op` is one of `ekabuild-reserve-1`'s.
pub(crate) fn is_reserve_op(op: Op) -> bool {
    matches!(
        op,
        Op::ReserveSlot | Op::ReserveCancel | Op::ReserveStatus | Op::ReserveBind
    )
}

/// The daemon's grant table.
#[derive(Debug)]
pub(crate) struct Reservations {
    table: Mutex<DrfQueue>,
    origin: Instant,
    changed: Notify,
    ttl: Duration,
    /// The derivations each held reservation's build request targets
    /// (by token id), for `QueryActiveBuilds` (concern 228).
    running: Mutex<std::collections::BTreeMap<u64, Vec<StorePath>>>,
}

impl Reservations {
    fn new(d: &Daemon) -> Self {
        let cfg = DrfConfig {
            capacity: Capacity {
                slots: 1,
                memory: crate::peer_ops::mem_total(),
            },
            local_reserved: d.settings.peer.local_reserved_slots,
            // Decision 6's per-orchestrator cap.
            max_slots: d.settings.remote.orchestrator_max_slots,
            weights: d
                .settings
                .peer
                .share
                .iter()
                .map(|(n, w)| (n.clone(), *w as f64 / 1000.0))
                .collect(),
            ..DrfConfig::default()
        };
        // A random epoch per start (std's randomly keyed hasher, over the
        // time and pid).
        let epoch = {
            use std::hash::BuildHasher;
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |t| t.as_nanos());
            std::collections::hash_map::RandomState::new().hash_one((nanos, std::process::id()))
        };
        Self {
            table: Mutex::new(DrfQueue::new(cfg, epoch)),
            origin: Instant::now(),
            changed: Notify::new(),
            ttl: Duration::from_secs(d.settings.peer.reserve_ttl.max(1)),
            running: Mutex::new(std::collections::BTreeMap::new()),
        }
    }

    fn now(&self) -> Duration {
        self.origin.elapsed()
    }

    /// Run `f` on the table after bringing capacity and local load up to
    /// date; wakes waiters if anything was granted or expired.
    fn with<T>(&self, d: &Arc<Daemon>, f: impl FnOnce(&mut DrfQueue, Duration) -> T) -> T {
        let pool = d.builds().scheduler.pool();
        let (slots, _) = pool.limits();
        let (used, _) = pool.in_use();
        let now = self.now();
        let mut t = lock(&self.table);
        let cap = t.config().capacity;
        if cap.slots != slots {
            t.set_capacity(
                Capacity {
                    slots,
                    memory: cap.memory,
                },
                now,
            );
        }
        // Builds holding pool slots that are not bound reservations are
        // local (or unreserved) ones.
        let local = used.saturating_sub(t.bound());
        t.set_local(local, now);
        let r = f(&mut t, now);
        let woke = !t.take_granted().is_empty();
        let c = t.counters();
        drop(t);
        if woke {
            self.changed.notify_waiters();
        }
        tracing::trace!(
            "reservations: {} reserved, {} granted, {} bound, {} cancelled, {} expired",
            c.reserved,
            c.granted,
            c.bound,
            c.cancelled,
            c.expired
        );
        r
    }

    fn answer(&self, token: Token, st: Result<State, Refusal>, now: Duration) -> ReserveAnswer {
        let wt = ReserveToken {
            epoch: token.epoch,
            id: token.id,
        };
        match st {
            Ok(State::Granted { expires }) => ReserveAnswer::Granted {
                token: wt,
                expires_ms: ms(expires.saturating_sub(now)),
            },
            Ok(State::Queued { position, eta }) => ReserveAnswer::Queued {
                token: wt,
                position: u64::from(position),
                eta_ms: ms(eta),
            },
            Ok(State::Bound) => ReserveAnswer::Bound { token: wt },
            Err(r) => refused(r),
        }
    }

    fn shares(&self, d: &Arc<Daemon>) -> (u64, u64, Vec<OrchestratorShare>) {
        self.with(d, |t, _| {
            let usable = t
                .config()
                .capacity
                .slots
                .saturating_sub(t.config().local_reserved);
            let shares = t
                .shares()
                .into_iter()
                .map(|s| OrchestratorShare {
                    orchestrator: s.orchestrator,
                    weight_milli: (s.weight * 1000.0).round() as u64,
                    granted: u64::from(s.granted),
                    bound: u64::from(s.bound),
                    queued: u64::from(s.queued),
                    dominant_milli: (s.dominant * 1000.0).round() as u64,
                })
                .collect();
            (u64::from(usable), u64::from(t.free().slots), shares)
        })
    }
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn token(t: ReserveToken) -> Token {
    Token {
        epoch: t.epoch,
        id: t.id,
    }
}

fn refused(r: Refusal) -> ReserveAnswer {
    let (reason, message) = match r {
        Refusal::Restarted => (
            RefuseReason::Restarted,
            "the builder restarted; reserve again",
        ),
        Refusal::Expired => (
            RefuseReason::Expired,
            "the reservation expired or is unknown",
        ),
        Refusal::NotGranted => (RefuseReason::NotGranted, "the reservation is still queued"),
        Refusal::QueueFull => (
            RefuseReason::QueueFull,
            "too many queued reservations from this orchestrator",
        ),
        Refusal::TooLarge => (
            RefuseReason::Unsupported,
            "the job needs more than this builder grants",
        ),
    };
    ReserveAnswer::Refused {
        reason,
        message: message.to_owned(),
    }
}

/// The daemon's table, when reservations are on.
pub(crate) fn table(d: &Arc<Daemon>) -> Option<&Arc<Reservations>> {
    d.reservations
        .get_or_init(|| enabled(d).then(|| Arc::new(Reservations::new(d))))
        .as_ref()
}

/// Who reserves: a peer's authenticated node id, a trusted session's
/// stated id.
fn orchestrator(peer: Option<&Arc<PeerSession>>, stated: &str) -> String {
    match peer {
        Some(p) => p.peer.node.clone(),
        None if stated.is_empty() => LOCAL_ORCHESTRATOR.to_owned(),
        None => stated.to_owned(),
    }
}

/// A reservation a session holds: released (or withdrawn) when dropped.
#[derive(Debug)]
pub(crate) struct Held {
    res: Arc<Reservations>,
    daemon: Arc<Daemon>,
    token: Token,
}

impl Held {
    /// The build request this reservation admitted targets `drvs`: shown
    /// on their `QueryActiveBuilds` entries until it is released
    /// (concern 228).
    pub(crate) fn attach(self, drvs: Vec<StorePath>) -> Self {
        if !drvs.is_empty() {
            lock(&self.res.running).insert(self.token.id, drvs);
        }
        self
    }
}

/// The reservation and grant state of the builds running under one, by
/// derivation, as extra keys of Determinate's `ActiveBuildInfo`
/// (`QueryActiveBuilds`, concern 228; `docs/m7-design.md` §5.2
/// "Visibility"): the reserving orchestrator, the reservation's state, and
/// that orchestrator's weight and share of this builder (its granted,
/// bound and queued reservations and its dominant share). Empty when
/// reservations are off. Determinate's parser reads its keys with
/// `json::at` and ignores others, so the object stays compatible.
pub(crate) fn active_reservations(
    d: &Arc<Daemon>,
) -> std::collections::BTreeMap<StorePath, serde_json::Value> {
    let mut out = std::collections::BTreeMap::new();
    let Some(res) = table(d) else {
        return out;
    };
    let running = lock(&res.running).clone();
    if running.is_empty() {
        return out;
    }
    let t = lock(&res.table);
    let shares = t.shares();
    let epoch = t.epoch();
    for (id, drvs) in running {
        let token = Token { epoch, id };
        let Some(orch) = t.owner(token).map(str::to_owned) else {
            continue;
        };
        let state = match t.peek(token) {
            Ok(State::Bound) => "bound",
            Ok(State::Granted { .. }) => "granted",
            Ok(State::Queued { .. }) => "queued",
            Err(_) => continue,
        };
        let share = shares.iter().find(|s| s.orchestrator == orch);
        let v = serde_json::json!({
            "token": format!("{epoch:x}-{id}"),
            "orchestrator": orch,
            "state": state,
            "weight": share.map(|s| s.weight),
            "granted": share.map(|s| s.granted),
            "bound": share.map(|s| s.bound),
            "queued": share.map(|s| s.queued),
            "dominantShare": share.map(|s| s.dominant),
        });
        for drv in drvs {
            out.insert(drv, v.clone());
        }
    }
    out
}

impl Drop for Held {
    fn drop(&mut self) {
        lock(&self.res.running).remove(&self.token.id);
        let t = self.token;
        self.res.with(&self.daemon, |q, now| q.release(t, now));
        self.res.changed.notify_waiters();
    }
}

/// Wait while `t` is queued, up to `wait`; its state then.
async fn wait_queued(
    res: &Reservations,
    d: &Arc<Daemon>,
    t: Token,
    wait: Duration,
) -> (Result<State, Refusal>, Duration) {
    let until = Instant::now() + wait.min(MAX_WAIT);
    loop {
        let notified = res.changed.notified();
        let (st, now) = res.with(d, |q, now| (q.status(t, now), now));
        if !matches!(st, Ok(State::Queued { .. })) || Instant::now() >= until {
            return (st, now);
        }
        let left = until.saturating_duration_since(Instant::now());
        let _ = tokio::time::timeout(left.min(POLL), notified).await;
    }
}

/// The session's reservation for a build: the one it bound (waited for
/// if it is still queued), or for a peer on a daemon with reservations on
/// an implicit one, bound when granted and waited for. `None`: build
/// unreserved.
pub(crate) async fn for_build(
    d: &Arc<Daemon>,
    peer: Option<&Arc<PeerSession>>,
    bound: &mut Option<Held>,
) -> Option<Held> {
    let held = match bound.take() {
        Some(h) => h,
        None => {
            let p = peer?;
            let res = Arc::clone(table(d)?);
            let orch = orchestrator(Some(p), "");
            let r = res.with(d, |q, now| {
                let (t, _) =
                    q.reserve_unstated(&orch, Demand::default(), DEFAULT_EST, res.ttl, now)?;
                q.bind_when_granted(t, now).map(|_| t)
            });
            match r {
                // From here the guard withdraws it if the client goes away.
                Ok(t) => Held {
                    res,
                    daemon: Arc::clone(d),
                    token: t,
                },
                Err(e) => {
                    // Nothing this builder could ever grant: build
                    // unreserved.
                    tracing::debug!(
                        "implicit reservation for {}: {}",
                        p.peer.short(),
                        e.as_str()
                    );
                    return None;
                }
            }
        }
    };
    let started = Instant::now();
    loop {
        match wait_queued(&held.res, d, held.token, MAX_WAIT).await.0 {
            Ok(State::Bound) => {
                if started.elapsed() > POLL {
                    tracing::debug!(
                        "build admitted after {:.1} s in the reservation queue",
                        started.elapsed().as_secs_f64()
                    );
                }
                return Some(held);
            }
            // Bound explicitly only on a grant; bind it now.
            Ok(State::Granted { .. }) => {
                let t = held.token;
                if held.res.with(d, |q, now| q.bind(t, now)).is_ok() {
                    return Some(held);
                }
            }
            Ok(State::Queued { .. }) => {}
            // Gone (cannot happen while polled): build unreserved rather
            // than fail.
            Err(_) => return None,
        }
    }
}

/// Serve one `ekabuild-reserve-1` operation. `bound` is the session's
/// bound grant.
pub(crate) async fn serve_op(
    d: &Arc<Daemon>,
    peer: Option<&Arc<PeerSession>>,
    op: Op,
    payload: &mut Payload<'_>,
    bound: &mut Option<Held>,
) -> Result<Vec<u8>, OpError> {
    let body = payload.read_to_end_bounded(1 << 20).await.map_err(op_err)?;
    let Some(res) = table(d).cloned() else {
        // Not negotiated without the setting; answer politely anyway.
        return Ok(ReserveAnswer::Refused {
            reason: RefuseReason::Disabled,
            message: "reservations are off on this builder (peer-reservations)".into(),
        }
        .encode());
    };
    // Only the orchestrator that reserved may see, bind or cancel.
    let mine = |t: Token, who: &str| res.with(d, |q, _| q.owner(t) == Some(who));
    match op {
        Op::ReserveSlot => {
            let req = ReserveRequest::decode(&body).map_err(op_err)?;
            let orch = orchestrator(peer, &req.orchestrator);
            let me = crate::peer_ops::node_info(d, Vec::new());
            if !me.systems.contains(&req.system)
                || req.features.iter().any(|f| !me.features.contains(f))
            {
                return Ok(ReserveAnswer::Refused {
                    reason: RefuseReason::Unsupported,
                    message: format!(
                        "this builder does not build '{}' with features [{}]",
                        req.system,
                        req.features.join(", ")
                    ),
                }
                .encode());
            }
            let ttl = if req.ttl_ms == 0 {
                res.ttl
            } else {
                Duration::from_millis(req.ttl_ms)
            };
            let stated = (req.est_ms != 0).then(|| Duration::from_millis(req.est_ms));
            let demand = Demand {
                slots: 1,
                memory: req.memory,
            };
            let a = res.with(d, |q, now| {
                // No estimate: charged what this orchestrator's builds held
                // here lately when granted (concern 241), else M5's `R`.
                let r = match stated {
                    Some(est) => q.reserve(&orch, demand, est, ttl, now),
                    None => q.reserve_unstated(&orch, demand, DEFAULT_EST, ttl, now),
                };
                match r {
                    Ok((t, st)) => res.answer(t, Ok(st), now),
                    Err(r) => refused(r),
                }
            });
            tracing::debug!(
                "reserve from {}: {}",
                &orch[..orch.len().min(10)],
                match &a {
                    ReserveAnswer::Granted { .. } => "granted".to_owned(),
                    ReserveAnswer::Queued { position, .. } => format!("queued at {position}"),
                    ReserveAnswer::Bound { .. } => "bound".to_owned(),
                    ReserveAnswer::Refused { reason, .. } =>
                        format!("refused ({})", reason.as_str()),
                }
            );
            Ok(a.encode())
        }
        Op::ReserveCancel => {
            let t = token(ReserveToken::decode(&body).map_err(op_err)?);
            let who = orchestrator(peer, "");
            let ok = (peer.is_none() || mine(t, &who)) && res.with(d, |q, now| q.cancel(t, now));
            let mut w = ekabuild_wire::cas::Writer::new();
            w.u64(u64::from(ok));
            Ok(w.finish())
        }
        Op::ReserveStatus => {
            let req = ReserveStatusRequest::decode(&body).map_err(op_err)?;
            let answer = match req.token {
                None => None,
                Some(wt) => {
                    let t = token(wt);
                    let who = orchestrator(peer, "");
                    if peer.is_some() && t.epoch == res.with(d, |q, _| q.epoch()) && !mine(t, &who)
                    {
                        Some(refused(Refusal::Expired))
                    } else {
                        let (st, now) =
                            wait_queued(&res, d, t, Duration::from_millis(req.wait_ms)).await;
                        Some(res.answer(t, st, now))
                    }
                }
            };
            let (slots, free, shares) = res.shares(d);
            Ok(ReserveStatusReport {
                answer,
                slots,
                free,
                shares,
            }
            .encode())
        }
        Op::ReserveBind => {
            let wt = ReserveToken::decode(&body).map_err(op_err)?;
            let t = token(wt);
            let who = orchestrator(peer, "");
            let epoch = res.with(d, |q, _| q.epoch());
            let r = if t.epoch != epoch {
                Err(Refusal::Restarted)
            } else if peer.is_some() && !mine(t, &who) {
                Err(Refusal::Expired)
            } else {
                res.with(d, |q, now| q.bind_when_granted(t, now).map(|st| (st, now)))
            };
            Ok(match r {
                Ok((st, now)) => {
                    // A session binds one build at a time: a reservation
                    // bound earlier and not used is given back.
                    *bound = Some(Held {
                        res: Arc::clone(&res),
                        daemon: Arc::clone(d),
                        token: t,
                    });
                    res.answer(t, Ok(st), now)
                }
                Err(e) => refused(e),
            }
            .encode())
        }
        _ => {
            Reader::new(&body).end().map_err(op_err)?;
            Err(OpError::new(format!("{} is not a reservation", op.name())))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_map_to_wire_reasons() {
        for (r, w) in [
            (Refusal::Restarted, RefuseReason::Restarted),
            (Refusal::Expired, RefuseReason::Expired),
            (Refusal::NotGranted, RefuseReason::NotGranted),
            (Refusal::QueueFull, RefuseReason::QueueFull),
            (Refusal::TooLarge, RefuseReason::Unsupported),
        ] {
            match refused(r) {
                ReserveAnswer::Refused { reason, .. } => assert_eq!(reason, w),
                a => panic!("{a:?}"),
            }
        }
        assert_eq!(orchestrator(None, ""), "local");
        assert_eq!(orchestrator(None, "home"), "home");
    }

    /// Concern 228: a build running under a reservation shows it, and its
    /// orchestrator's share, as an extra `reservation` key of its
    /// `QueryActiveBuilds` entry, until the reservation is released; off,
    /// there is none.
    #[tokio::test]
    async fn active_builds_show_their_reservation() {
        let dir = tempfile::tempdir().unwrap();
        let off = crate::trees::tests::daemon(&dir.path().join("off"), "");
        assert!(active_reservations(&off).is_empty());

        let d = crate::trees::tests::daemon_with(&dir.path().join("on"), "", |s| {
            s.set("peer-reservations", "on").unwrap();
            s.set("peer-share", "orch-a=2").unwrap();
            s.set("max-jobs", "2").unwrap();
        });
        let res = Arc::clone(table(&d).unwrap());
        let drv = StorePath::from_base_name("ffffffffffffffffffffffffffffffff-x.drv").unwrap();
        let t = res
            .with(&d, |q, now| {
                let (t, _) =
                    q.reserve_unstated("orch-a", Demand::default(), DEFAULT_EST, res.ttl, now)?;
                q.bind_when_granted(t, now).map(|_| t)
            })
            .unwrap();
        let held = Held {
            res: Arc::clone(&res),
            daemon: Arc::clone(&d),
            token: t,
        }
        .attach(vec![drv.clone()]);
        let shown = active_reservations(&d);
        let r = &shown[&drv];
        assert_eq!(r["orchestrator"], "orch-a");
        assert_eq!(r["state"], "bound");
        assert_eq!(r["token"], format!("{:x}-{}", t.epoch, t.id));
        assert!((r["weight"].as_f64().unwrap() - 2.0).abs() < 1e-9, "{r}");
        assert_eq!(
            (r["granted"].as_u64(), r["bound"].as_u64()),
            (Some(0), Some(1))
        );
        assert_eq!(r["queued"], 0);
        assert!(r["dominantShare"].as_f64().unwrap() > 0.0, "{r}");
        // A plain object: Determinate's `ActiveBuildInfo` parser reads its
        // own keys with `json::at` and ignores this one.
        assert!(r.is_object());
        drop(held);
        assert!(active_reservations(&d).is_empty());
        // The whole reply stays an array of builds (none run here).
        let v: serde_json::Value =
            serde_json::from_str(&crate::build_ops::active_builds_json(&d)).unwrap();
        assert!(v.as_array().unwrap().is_empty());
    }
}
