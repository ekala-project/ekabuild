//! Leases in the daemon (`docs/m6-design.md` §3, M6b WP6): the lender's
//! book of issued leases and their limits, and the borrower's lease
//! executors.
//!
//! **Lender.** `ekabuild lease issue` (`LeaseAdmin`) stores a lease
//! (BLAKE3 of the secret, never the secret; `ekabuild-store::lease`) and
//! prints an `ekalease2` ticket signed with the node key. While a lease is
//! open, unknown nodes are admitted to redeem it (§8.1); `LeaseRedeem`
//! compares the secret in constant time, allows [`MAX_ATTEMPTS`] wrong
//! ones per lease, and binds the first redeeming node (single redemption;
//! that node may redeem again, e.g. after a restart). The bound node is
//! then admitted, and each of its sessions is a [`PeerSession`] with role
//! `build` and the lease ([`Lent`]):
//!
//! - **Never a trusted user** (§3.4): everything `crate::peer_auth` says
//!   for peers holds, plus `sandbox-fallback = false`.
//! - **Limits** (§3.3): `jobs` concurrent build requests (a semaphore,
//!   inside the daemon-wide pool), `cores` per build, the lender's caps on
//!   `max-silent-time`, `timeout` and `max-build-log-size`, and a disk
//!   quota ([`Quota`]) charged with pushed CAS bytes and the narSize of
//!   paths imported or built; once it is used up, pushes, imports and
//!   builds are refused (nothing is evicted).
//! - **Lease set** (§3.3): the paths the borrower imported, adopted or
//!   built under the lease ([`Lent::roots`], persisted), and their
//!   closures. `NarFromPath`, `CasManifests` and `CasFetch*` are confined
//!   to it, objects by the set's manifests; `QueryValidPaths` and path
//!   infos stay truthful (upstream behaviour). `QueryAllValidPaths` and
//!   the inventory need `serve`, which a lease does not give, so the
//!   borrower probes and copies back by NAR.
//! - **End** (§3.2): at expiry, on `ekabuild lease revoke` (or the
//!   borrower releasing it), the lease's connections are closed, so its
//!   running builds are lost and re-placed by the borrower. The node stays
//!   admitted for `remote-pin-lease`, without roles, to read the
//!   lease's state. **Drain**: no new builds; running ones, copy-back and
//!   reads go on until expiry.
//! - **Usage** (no billing): builds, bytes in and out, disk charged;
//!   `ekabuild lease list` shows them.
//!
//! **Borrower.** `ekabuild lease accept <ticket>` redeems the ticket and
//! adds executor `lease:<id>` to the [`ExecutorSet`](ekabuild_sched::ExecutorSet)
//! (`crate::remote::RemoteBuilders::add_dynamic`), persisted until the lease
//! ends. Its class is `verified` by default (Decision 7): outputs are
//! imported only when a second machine agrees; `--trust trusted` pins the
//! lender's signing key (from the ticket or `--key`) as its `builder-keys`;
//! `untrusted` takes fixed-output derivations only. A job is placed on a
//! lease only while it is active and `1.5 × est(j) < remaining`, never in
//! the last [`ENDING_WINDOW`] ([`placeable`]). A monitor long-polls the
//! lender (`LeaseStatus`, answered at once on a drain, revocation or
//! `LeaseEnding`) and stops placing on a draining or ending lease, and
//! retires the executor when the lease ends. It watches the lease set's
//! inventory ([`watch`]) instead of probing for it.
//!
//! **`ekalease1`** (§3.5): an ekapkgs ticket gives the same executor over
//! ALPN `ekapkgs/lease/1`, redeemed on every connection; the lender is a
//! stock `nix daemon --stdio --force-untrusted`, so there is no status
//! poll (the lease ends at its expiry) and outputs follow Decision 33.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use ekabuild_config::DaemonSettings;
use ekabuild_config::machines::MachineTrust;
use ekabuild_core::{BuildOutcome, BuildResult, StorePath};
use ekabuild_peer::iroh::{AllowList, Endpoint, EndpointId, IrohConnector, PeerTarget};
use ekabuild_peer::lease::wire::{
    AdminRequest, LeaseState, RedeemReply, RedeemRequest, RedeemStatus, StatusReply, StatusRequest,
    Usage,
};
use ekabuild_peer::lease::{
    self as plib, AnyTicket, ENDING_WINDOW, LeaseId, Limits, Quota, Ticket, placeable, unix_now,
};
use ekabuild_sched::executor::JobShape;
use ekabuild_store::lease::{BorrowedRow, LentRow};
use ekabuild_wire::cas::{InventoryDelta, ObjectKey, Reader, StreamWriter};
use ekabuild_wire::daemon::{NarSink, OpError};
use ekabuild_wire::peer::{SampleDelta, WATCH_HEARTBEAT, WatchEntry, WatchRequest};
use ekabuild_wire::worker::Op;
use iroh::endpoint::{Connection, VarInt};
use parking_lot::Mutex;
use serde_json::json;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::cas_ops::Caller;
use crate::peer_auth::PeerSession;
use crate::state::{Daemon, op_err};

/// Wrong secrets a lease takes before it is locked (§8.3).
pub(crate) const MAX_ATTEMPTS: u32 = 5;

/// How often a borrower asks the lender for the lease's state.
const POLL: Duration = Duration::from_secs(3);

/// Ended leases are listed (and kept in the DB) this long.
const KEEP_ENDED: u64 = 24 * 3600;

fn short(node: &str) -> &str {
    &node[..node.len().min(10)]
}

/// Operations that add to the lender's store.
fn imports(op: Op) -> bool {
    use Op::*;
    matches!(
        op,
        AddToStore
            | AddTextToStore
            | AddToStoreNar
            | AddMultipleToStore
            | CasPushPack
            | CasPushStream
            | CasAdoptPaths
            | CasStage
            | EnsurePath
            | RegisterDrvOutput
    )
}

fn builds(op: Op) -> bool {
    matches!(
        op,
        Op::BuildPaths | Op::BuildPathsWithResults | Op::BuildDerivation
    )
}

// ---------------------------------------------------------------------
// Lender

/// What a lease set lets its borrower read: the closure of its roots, and
/// (once a CAS read asked) the objects their manifests name.
#[derive(Debug, Default)]
struct Scope {
    generation: u64,
    paths: HashSet<StorePath>,
    keys: Option<HashSet<ObjectKey>>,
}

#[derive(Debug)]
struct LentState {
    state: LeaseState,
    node: Option<String>,
    attempts: u32,
}

/// One lease this daemon lent.
#[derive(Debug)]
pub(crate) struct Lent {
    id: String,
    secret_hash: [u8; 32],
    created: u64,
    expiry: u64,
    limits: Limits,
    systems: Vec<String>,
    features: Vec<String>,
    st: Mutex<LentState>,
    quota: Quota,
    jobs: Arc<Semaphore>,
    builds: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    /// CPU time of the lease's builds (cgroup `cpu.stat`, µs).
    cpu_usec: AtomicU64,
    /// The lease set's roots.
    roots: Mutex<BTreeSet<StorePath>>,
    generation: AtomicU64,
    scope: Mutex<Option<Arc<Scope>>>,
    /// The bound node's connections, closed when the lease ends.
    conns: Mutex<Vec<Connection>>,
    /// Woken when the state changes or CPU time is used up (long-polled
    /// `LeaseStatus`, the pushed `LeaseEnding`).
    changed: tokio::sync::Notify,
}

impl Lent {
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// The state now (an active lease past its expiry is expired).
    pub(crate) fn state(&self) -> LeaseState {
        let s = self.st.lock().state;
        if !s.ended() && unix_now() >= self.expiry {
            LeaseState::Expired
        } else {
            s
        }
    }

    /// Redeemed and neither ended nor expired.
    pub(crate) fn live(&self) -> bool {
        matches!(self.state(), LeaseState::Active | LeaseState::Draining)
    }

    pub(crate) fn node(&self) -> Option<String> {
        self.st.lock().node.clone()
    }

    pub(crate) fn usage(&self) -> Usage {
        Usage {
            builds: self.builds.load(Ordering::SeqCst),
            bytes_in: self.bytes_in.load(Ordering::SeqCst),
            bytes_out: self.bytes_out.load(Ordering::SeqCst),
            disk: self.quota.used(),
            cpu_usec: self.cpu_usec.load(Ordering::SeqCst),
        }
    }

    /// The lease's checks for `op`, after the session's roles (§3.3).
    pub(crate) fn authorize(&self, op: Op) -> Result<(), String> {
        let state = self.state();
        if !matches!(state, LeaseState::Active | LeaseState::Draining) {
            return Err(format!("lease {} has ended ({})", self.id, state.as_str()));
        }
        if imports(op) || builds(op) {
            self.quota.check()?;
        }
        if builds(op) && state == LeaseState::Draining {
            return Err(format!(
                "lease {} is draining: it takes no new builds",
                self.id
            ));
        }
        if builds(op) && self.cpu_used_up() {
            return Err(format!(
                "lease {} has used its {} s of CPU time: it takes no new builds",
                self.id, self.limits.cpu_seconds
            ));
        }
        Ok(())
    }

    /// Whether the lease's builds used its CPU time (`--cpu`).
    pub(crate) fn cpu_used_up(&self) -> bool {
        let limit = self.limits.cpu_seconds;
        limit > 0 && self.cpu_usec.load(Ordering::SeqCst) >= limit.saturating_mul(1_000_000)
    }

    /// `LeaseEnding` (§3.2): in its last [`ENDING_WINDOW`] or out of CPU
    /// time, the borrower places nothing new.
    fn ending(&self) -> bool {
        plib::until(self.expiry) <= ENDING_WINDOW || self.cpu_used_up()
    }

    fn reply(&self) -> StatusReply {
        StatusReply {
            id: self.id.clone(),
            state: self.state(),
            expiry: self.expiry,
            usage: self.usage(),
            ending: self.ending(),
        }
    }

    /// A borrower's settings, within the lender's limits (§3.3, §3.4).
    pub(crate) fn clamp(&self, s: &mut DaemonSettings) {
        let l = &self.limits;
        s.cores =
            u32::try_from(Limits::cap(u64::from(s.cores), u64::from(l.cores))).unwrap_or(s.cores);
        let cap_i = |v: i64, limit: u64| {
            i64::try_from(Limits::cap(u64::try_from(v).unwrap_or(0), limit)).unwrap_or(v)
        };
        s.max_silent_time = cap_i(s.max_silent_time, l.max_silent_time);
        s.timeout = cap_i(s.timeout, l.timeout);
        s.max_build_log_size = Limits::cap(s.max_build_log_size, l.max_log_size);
        s.other
            .insert("sandbox-fallback".to_owned(), "false".to_owned());
    }

    /// A slot of the lease's `jobs` for one build request (held while it
    /// runs; further requests wait).
    pub(crate) async fn build_slot(&self) -> Result<OwnedSemaphorePermit, String> {
        let p = Arc::clone(&self.jobs)
            .acquire_owned()
            .await
            .map_err(|_| format!("lease {} has ended", self.id))?;
        self.builds.fetch_add(1, Ordering::SeqCst);
        Ok(p)
    }

    /// Charge `n` bytes about to be imported (refused past the quota).
    pub(crate) fn try_charge(&self, n: u64) -> Result<(), String> {
        self.quota.try_charge(n)?;
        self.bytes_in.fetch_add(n, Ordering::SeqCst);
        Ok(())
    }

    /// Count `usec` microseconds of CPU time one of the lease's builds
    /// took (its cgroup's `cpu.stat`, `crate::build_ops`).
    pub(crate) fn add_cpu(&self, usec: u64) {
        let was = self.cpu_used_up();
        self.cpu_usec.fetch_add(usec, Ordering::SeqCst);
        if !was && self.cpu_used_up() {
            tracing::info!(
                "lease {} used its {} s of CPU time: no new builds",
                self.id,
                self.limits.cpu_seconds
            );
            self.changed.notify_waiters();
        }
    }

    /// Count `n` bytes the borrower read.
    pub(crate) fn read_bytes(&self, n: u64) {
        self.bytes_out.fetch_add(n, Ordering::SeqCst);
    }

    /// Keep `conn` to close it when the lease ends.
    pub(crate) fn track(&self, conn: Connection) {
        let mut c = self.conns.lock();
        c.retain(|c| c.close_reason().is_none());
        if !c.iter().any(|x| x.stable_id() == conn.stable_id()) {
            c.push(conn);
        }
    }

    fn row(&self) -> LentRow {
        let st = self.st.lock();
        LentRow {
            id: self.id.clone(),
            secret_hash: self.secret_hash,
            created: self.created,
            expiry: self.expiry,
            limits: serde_json::to_string(&self.limits).unwrap_or_default(),
            systems: serde_json::to_string(&self.systems).unwrap_or_default(),
            features: serde_json::to_string(&self.features).unwrap_or_default(),
            redeemed_by: st.node.clone(),
            attempts: st.attempts,
            state: st.state.as_str().to_owned(),
            usage: serde_json::to_string(&self.usage()).unwrap_or_default(),
        }
    }

    fn from_row(r: LentRow, roots: Vec<StorePath>) -> Self {
        let limits: Limits = serde_json::from_str(&r.limits).unwrap_or_default();
        let usage: Usage = serde_json::from_str(&r.usage).unwrap_or_default();
        Self {
            jobs: Arc::new(Semaphore::new(limits.jobs.max(1) as usize)),
            quota: Quota::new(limits.disk, usage.disk),
            st: Mutex::new(LentState {
                state: LeaseState::parse(&r.state).unwrap_or(LeaseState::Revoked),
                node: r.redeemed_by,
                attempts: r.attempts,
            }),
            builds: AtomicU64::new(usage.builds),
            bytes_in: AtomicU64::new(usage.bytes_in),
            bytes_out: AtomicU64::new(usage.bytes_out),
            cpu_usec: AtomicU64::new(usage.cpu_usec),
            roots: Mutex::new(roots.into_iter().collect()),
            generation: AtomicU64::new(0),
            scope: Mutex::new(None),
            conns: Mutex::new(Vec::new()),
            changed: tokio::sync::Notify::new(),
            id: r.id,
            secret_hash: r.secret_hash,
            created: r.created,
            expiry: r.expiry,
            systems: serde_json::from_str(&r.systems).unwrap_or_default(),
            features: serde_json::from_str(&r.features).unwrap_or_default(),
            limits,
        }
    }

    /// The lease set's scope (blocking: reads the DB).
    fn scope(&self, d: &Daemon, keys: bool) -> Result<Arc<Scope>, String> {
        let generation = self.generation.load(Ordering::SeqCst);
        if let Some(s) = self.scope.lock().clone()
            && s.generation == generation
            && (!keys || s.keys.is_some())
        {
            return Ok(s);
        }
        let roots: Vec<StorePath> = self.roots.lock().iter().cloned().collect();
        let mut paths = HashSet::new();
        let mut todo = roots;
        while let Some(p) = todo.pop() {
            if paths.contains(&p) {
                continue;
            }
            let Some(rec) = d.valid_record(&p).map_err(|e| e.msg)? else {
                continue;
            };
            todo.extend(
                rec.info
                    .info
                    .references
                    .into_iter()
                    .filter(|r| !paths.contains(r)),
            );
            paths.insert(p);
        }
        let keys = keys.then(|| {
            let v: Vec<StorePath> = paths.iter().cloned().collect();
            crate::cas_ops::manifests(d, &v)
                .iter()
                .flat_map(|m| m.keys.iter().copied())
                .collect()
        });
        let s = Arc::new(Scope {
            generation,
            paths,
            keys,
        });
        *self.scope.lock() = Some(Arc::clone(&s));
        Ok(s)
    }
}

/// The daemon's leases, both sides (in [`crate::mesh::Mesh`]).
#[derive(Debug, Default)]
pub(crate) struct LeaseBook {
    lent: Mutex<BTreeMap<String, Arc<Lent>>>,
    borrowed: Mutex<BTreeMap<String, Arc<Borrowed>>>,
    /// The listening endpoint's admission list, once it is up.
    allow: OnceLock<AllowList>,
}

impl LeaseBook {
    /// The live lease bound to `node`, if any.
    pub(crate) fn bound(&self, node: &str) -> Option<Arc<Lent>> {
        self.lent
            .lock()
            .values()
            .find(|l| l.live() && l.node().as_deref() == Some(node))
            .cloned()
    }

    /// The latest lease `node` redeemed, in any state.
    fn of_node(&self, node: &str) -> Option<Arc<Lent>> {
        self.lent
            .lock()
            .values()
            .filter(|l| l.node().as_deref() == Some(node))
            .max_by_key(|l| l.created)
            .cloned()
    }

    fn get(&self, id: &str) -> Option<Arc<Lent>> {
        self.lent.lock().get(id).cloned()
    }

    /// Admit unknown nodes while some lease has not ended: to redeem an
    /// open one, or to be told a live one was redeemed by another node
    /// (§8.3: the real borrower then revokes it).
    fn refresh_admission(&self) {
        let open = self.lent.lock().values().any(|l| !l.state().ended());
        if let Some(a) = self.allow.get() {
            a.admit_for_redemption(open);
        }
    }

    fn admit(&self, node: &str) {
        if let (Some(a), Ok(id)) = (self.allow.get(), node.parse::<EndpointId>()) {
            a.insert(id);
        }
    }

    /// Stop admitting `node` unless it has another live lease or a
    /// `peer-allow` entry.
    fn unadmit(&self, d: &Daemon, node: &str) {
        if self.bound(node).is_some() || d.mesh.has_allow_entry(node) {
            return;
        }
        if let (Some(a), Ok(id)) = (self.allow.get(), node.parse::<EndpointId>()) {
            a.remove(&id);
        }
    }
}

/// The lender's endpoint is up: load the leases, admit their nodes and
/// arm their timers. The borrower's leases come back too.
pub(crate) fn start(daemon: &Arc<Daemon>, allow: Option<AllowList>) {
    let book = &daemon.mesh.leases;
    if let Some(a) = allow {
        let _ = book.allow.set(a);
    }
    let now = unix_now();
    let _ = daemon
        .store
        .lease_prune_lent(now.saturating_sub(KEEP_ENDED));
    match daemon.store.lease_lent() {
        Ok(rows) => {
            for r in rows {
                let roots = daemon.store.lease_paths(&r.id).unwrap_or_default();
                let l = Arc::new(Lent::from_row(r, roots));
                if l.live()
                    && let Some(n) = l.node()
                {
                    book.admit(&n);
                }
                if !l.state().ended() {
                    arm_expiry(daemon, &l);
                }
                book.lent.lock().insert(l.id.clone(), l);
            }
        }
        Err(e) => eprintln!("warning: cannot read the lent leases: {e}"),
    }
    book.refresh_admission();
    match daemon.store.lease_borrowed() {
        Ok(rows) => {
            for r in rows {
                let state = LeaseState::parse(&r.state).unwrap_or(LeaseState::Revoked);
                if state.ended() || r.expiry <= now {
                    continue;
                }
                let d = Arc::clone(daemon);
                tokio::spawn(async move {
                    if let Err(e) = resume_borrowed(&d, r).await {
                        eprintln!("warning: cannot resume a borrowed lease: {e}");
                    }
                });
            }
        }
        Err(e) => eprintln!("warning: cannot read the borrowed leases: {e}"),
    }
}

/// End `l` at its expiry.
fn arm_expiry(d: &Arc<Daemon>, l: &Arc<Lent>) {
    let weak = Arc::downgrade(d);
    let l = Arc::clone(l);
    tokio::spawn(async move {
        tokio::time::sleep(plib::until(l.expiry)).await;
        if let Some(d) = weak.upgrade()
            && !l.st.lock().state.ended()
        {
            end_lent(&d, &l, LeaseState::Expired);
        }
    });
}

/// Persist `l`'s usage soon (its CPU time, when a build of it ends):
/// on a blocking thread when called within the runtime.
pub(crate) fn persist_usage(d: &Arc<Daemon>, l: &Arc<Lent>) {
    let (d, l) = (Arc::clone(d), Arc::clone(l));
    match tokio::runtime::Handle::try_current() {
        Ok(h) => {
            h.spawn_blocking(move || persist(&d, &l));
        }
        Err(_) => persist(&d, &l),
    }
}

fn persist(d: &Daemon, l: &Lent) {
    let r = l.row();
    if let Err(e) = d.store.lease_update_lent(
        &r.id,
        &r.state,
        r.redeemed_by.as_deref(),
        r.attempts,
        &r.usage,
    ) {
        tracing::warn!("persisting lease {}: {e}", r.id);
    }
}

/// End a lent lease: close its connections; its node keeps a role-less
/// admission for `remote-pin-lease` to read the state (§3.2).
fn end_lent(d: &Arc<Daemon>, l: &Arc<Lent>, state: LeaseState) {
    {
        let mut st = l.st.lock();
        if st.state.ended() {
            return;
        }
        st.state = state;
    }
    l.jobs.close();
    l.changed.notify_waiters();
    persist(d, l);
    for c in l.conns.lock().drain(..) {
        c.close(
            VarInt::from_u32(ekabuild_peer::iroh::CLOSE_REFUSED),
            b"lease ended",
        );
    }
    tracing::info!("lease {} {}", l.id, state.as_str());
    d.mesh.leases.refresh_admission();
    if let Some(node) = l.node() {
        let grace = Duration::from_secs(d.settings.remote.pin_lease);
        let weak = Arc::downgrade(d);
        tokio::spawn(async move {
            tokio::time::sleep(grace).await;
            if let Some(d) = weak.upgrade() {
                d.mesh.leases.unadmit(&d, &node);
            }
        });
    }
}

/// `ekabuild lease issue`.
async fn issue(d: &Arc<Daemon>, req: AdminRequest) -> Result<serde_json::Value, String> {
    let AdminRequest::Issue {
        duration,
        jobs,
        cores,
        disk,
        systems,
        features,
        addrs,
        timeout,
        max_silent_time,
        max_log_size,
        cpu,
    } = req
    else {
        return Err("internal error: not an issue request".into());
    };
    let ep = d.mesh.endpoint().ok_or_else(|| {
        "this daemon does not listen for peers: set 'peer-listen' to lend".to_owned()
    })?;
    if duration == 0 {
        return Err("a lease must last longer than zero".into());
    }
    if jobs == 0 {
        return Err("a lease needs at least one job".into());
    }
    let info = crate::peer_ops::node_info(d, Vec::new());
    let systems = if systems.is_empty() {
        info.systems
    } else {
        systems
    };
    let features = if features.is_empty() {
        info.features
    } else {
        features
    };
    let addrs = ticket_addrs(&ep, &addrs)?;
    let key = d.mesh.node_key()?;
    let secret = iroh::SecretKey::generate().to_bytes();
    let id = LeaseId::generate();
    let now = unix_now();
    let expiry = now + duration;
    let limits = Limits {
        jobs,
        cores,
        disk,
        max_silent_time,
        timeout,
        max_log_size,
        cpu_seconds: cpu,
    };
    let signing_key = signing_keys(&d.settings).into_iter().next();
    let ticket = Ticket {
        id,
        node: key.public(),
        secret,
        expiry,
        jobs,
        cores,
        disk,
        addrs,
        relays: ep.addr().relay_urls().map(ToString::to_string).collect(),
        systems: systems.clone(),
        features: features.clone(),
        signing_key,
    };
    let text = ticket.encode(&key)?;
    let l = Arc::new(Lent {
        id: id.to_string(),
        secret_hash: *blake3::hash(&secret).as_bytes(),
        created: now,
        expiry,
        jobs: Arc::new(Semaphore::new(jobs as usize)),
        quota: Quota::new(disk, 0),
        limits,
        systems,
        features,
        st: Mutex::new(LentState {
            state: LeaseState::Open,
            node: None,
            attempts: 0,
        }),
        builds: AtomicU64::new(0),
        bytes_in: AtomicU64::new(0),
        bytes_out: AtomicU64::new(0),
        cpu_usec: AtomicU64::new(0),
        roots: Mutex::new(BTreeSet::new()),
        generation: AtomicU64::new(0),
        scope: Mutex::new(None),
        conns: Mutex::new(Vec::new()),
        changed: tokio::sync::Notify::new(),
    });
    let row = l.row();
    let d2 = Arc::clone(d);
    tokio::task::spawn_blocking(move || d2.store.lease_put_lent(row))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    d.mesh
        .leases
        .lent
        .lock()
        .insert(l.id.clone(), Arc::clone(&l));
    d.mesh.leases.refresh_admission();
    arm_expiry(d, &l);
    tracing::info!(
        "issued lease {} until {expiry} ({jobs} jobs, {})",
        l.id,
        l.systems.join(" ")
    );
    Ok(json!({ "id": l.id, "ticket": text, "expiry": expiry }))
}

/// The direct addresses to put in a ticket: `explicit`, else the
/// endpoint's (its bound sockets that are not wildcards first).
pub(crate) fn ticket_addrs(
    ep: &Endpoint,
    explicit: &[String],
) -> Result<Vec<std::net::SocketAddr>, String> {
    if !explicit.is_empty() {
        return explicit
            .iter()
            .map(|a| {
                a.parse()
                    .map_err(|_| format!("invalid address '{a}' (want HOST:PORT)"))
            })
            .collect();
    }
    let mut out: Vec<std::net::SocketAddr> = ep
        .bound_sockets()
        .into_iter()
        .filter(|a| !a.ip().is_unspecified())
        .collect();
    for a in ep.addr().ip_addrs() {
        if !out.contains(a) {
            out.push(*a);
        }
    }
    Ok(out)
}

/// The public halves of `secret-key-files`.
fn signing_keys(s: &DaemonSettings) -> Vec<String> {
    s.secret_key_files
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .filter_map(|t| ekabuild_subst::SecretKey::parse(t.trim()).ok())
        .filter_map(|k| k.to_public_key().ok())
        .map(|p| p.to_string_repr())
        .collect()
}

/// `LeaseRedeem` (§3.1) from `peer`'s node.
pub(crate) async fn redeem(
    d: &Arc<Daemon>,
    peer: Option<&Arc<PeerSession>>,
    body: &[u8],
) -> Result<Vec<u8>, OpError> {
    let node = peer
        .map(|p| p.peer.node.clone())
        .ok_or_else(|| OpError::new("LeaseRedeem is for peer sessions"))?;
    let req: RedeemRequest =
        serde_json::from_slice(body).map_err(|e| op_err(format!("invalid LeaseRedeem: {e}")))?;
    let book = &d.mesh.leases;
    let reply = |l: Option<&Lent>, status: RedeemStatus| -> Result<Vec<u8>, OpError> {
        let r = RedeemReply {
            status,
            expiry: l.map_or(0, |l| l.expiry),
            limits: l.map(|l| l.limits.clone()).unwrap_or_default(),
            systems: l.map(|l| l.systems.clone()).unwrap_or_default(),
            features: l.map(|l| l.features.clone()).unwrap_or_default(),
            signing_keys: if status == RedeemStatus::Ok {
                signing_keys(&d.settings)
            } else {
                Vec::new()
            },
        };
        if status != RedeemStatus::Ok {
            tracing::warn!("refused a lease redemption by {}: {status:?}", short(&node));
        }
        serde_json::to_vec(&r).map_err(op_err)
    };
    let Some(l) = book.get(req.id.trim()) else {
        return reply(None, RedeemStatus::BadSecret);
    };
    let secret = BASE64URL_NOPAD
        .decode(req.secret.as_bytes())
        .unwrap_or_default();
    let status = {
        let mut st = l.st.lock();
        // Constant time (`blake3::Hash`'s `PartialEq`).
        let good = blake3::hash(&secret) == blake3::Hash::from_bytes(l.secret_hash);
        if st.attempts >= MAX_ATTEMPTS && st.node.as_deref() != Some(node.as_str()) {
            RedeemStatus::TooManyAttempts
        } else if !good {
            st.attempts += 1;
            RedeemStatus::BadSecret
        } else if st.state == LeaseState::Revoked {
            RedeemStatus::Revoked
        } else if st.state == LeaseState::Expired || unix_now() >= l.expiry {
            RedeemStatus::Expired
        } else {
            match st.node.as_deref() {
                Some(n) if n == node => RedeemStatus::Ok,
                Some(_) => RedeemStatus::AlreadyRedeemed,
                None => {
                    drop(st);
                    if book.bound(&node).is_some() {
                        RedeemStatus::NodeHasLease
                    } else {
                        let mut st = l.st.lock();
                        if st.node.is_none() {
                            st.node = Some(node.clone());
                            st.state = LeaseState::Active;
                            RedeemStatus::Ok
                        } else if st.node.as_deref() == Some(node.as_str()) {
                            RedeemStatus::Ok
                        } else {
                            RedeemStatus::AlreadyRedeemed
                        }
                    }
                }
            }
        }
    };
    if matches!(status, RedeemStatus::Ok | RedeemStatus::BadSecret) {
        let d2 = Arc::clone(d);
        let l2 = Arc::clone(&l);
        let _ = tokio::task::spawn_blocking(move || persist(&d2, &l2)).await;
    }
    if status == RedeemStatus::Ok {
        book.admit(&node);
        book.refresh_admission();
        tracing::info!("lease {} redeemed by {}", l.id, short(&node));
    }
    reply(Some(&l), status)
}

/// `LeaseStatus` (§3.2): the state of the lease `peer`'s node redeemed.
/// A body `{"release": true}` ends it (the borrower revoked it).
pub(crate) async fn status(
    d: &Arc<Daemon>,
    peer: Option<&Arc<PeerSession>>,
    body: &[u8],
) -> Result<Vec<u8>, OpError> {
    let p = peer.ok_or_else(|| OpError::new("LeaseStatus is for peer sessions"))?;
    let l = d
        .mesh
        .leases
        .of_node(&p.peer.node)
        .ok_or_else(|| OpError::new("this node holds no lease here"))?;
    let req: StatusRequest = if body.is_empty() {
        StatusRequest::default()
    } else {
        serde_json::from_slice(body).map_err(op_err)?
    };
    if req.release && l.live() {
        tracing::info!("lease {} released by its borrower", l.id);
        let (d2, l2) = (Arc::clone(d), Arc::clone(&l));
        tokio::task::spawn_blocking(move || end_lent(&d2, &l2, LeaseState::Revoked))
            .await
            .map_err(op_err)?;
    }
    // The long poll: answer once something the borrower does not know
    // happened (the pushed `LeaseEnding`, §3.2), or when the wait is over.
    if req.wait_ms > 0
        && let Some(known) = req.state
    {
        let until = tokio::time::Instant::now()
            + Duration::from_millis(req.wait_ms).min(Duration::from_secs(25));
        loop {
            let notified = l.changed.notified();
            if l.state() != known || l.ending() != req.ending {
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= until {
                break;
            }
            // Wake at the start of the ending window, or the expiry.
            let edge = if l.ending() {
                plib::until(l.expiry)
            } else {
                plib::until(l.expiry).saturating_sub(ENDING_WINDOW)
            };
            let wake = until.min(now + edge.max(Duration::from_millis(10)));
            tokio::select! {
                () = notified => {}
                () = tokio::time::sleep_until(wake) => {}
            }
        }
    }
    serde_json::to_vec(&l.reply()).map_err(op_err)
}

/// Record `paths` in the lease set of `peer`'s lease (they were imported,
/// adopted or built under it); with `charge`, their narSize counts
/// against the disk quota.
pub(crate) async fn record(
    d: &Arc<Daemon>,
    peer: Option<&Arc<PeerSession>>,
    paths: Vec<StorePath>,
    charge: bool,
) {
    let Some(l) = peer.and_then(|p| p.lent()).cloned() else {
        return;
    };
    let new: Vec<StorePath> = {
        let mut roots = l.roots.lock();
        paths
            .into_iter()
            .filter(|p| roots.insert(p.clone()))
            .collect()
    };
    if new.is_empty() {
        return;
    }
    l.generation.fetch_add(1, Ordering::SeqCst);
    let d = Arc::clone(d);
    let _ = tokio::task::spawn_blocking(move || {
        if charge {
            for p in &new {
                if let Ok(Some(r)) = d.valid_record(p) {
                    l.quota.charge(r.info.info.nar_size);
                    l.bytes_in.fetch_add(r.info.info.nar_size, Ordering::SeqCst);
                }
            }
        }
        if let Err(e) = d.store.lease_add_paths(&l.id, new) {
            tracing::warn!("recording lease {}'s paths: {e}", l.id);
        }
        persist(&d, &l);
    })
    .await;
}

/// The output paths of successful build results.
pub(crate) fn built_paths<'a>(
    results: impl IntoIterator<Item = &'a Option<BuildResult>>,
) -> Vec<StorePath> {
    results
        .into_iter()
        .flatten()
        .filter_map(|r| match &r.outcome {
            BuildOutcome::Success(s) => Some(
                s.built_outputs
                    .values()
                    .map(|o| o.out_path.clone())
                    .collect::<Vec<_>>(),
            ),
            BuildOutcome::Failure(_) => None,
        })
        .flatten()
        .collect()
}

/// `path` is in the lease set of `peer`'s lease (or the session holds
/// no lease).
pub(crate) async fn check_path(
    d: &Arc<Daemon>,
    peer: Option<&Arc<PeerSession>>,
    op: Op,
    path: &StorePath,
) -> Result<(), OpError> {
    let Some((p, l)) = peer.and_then(|p| p.lent().map(|l| (p, Arc::clone(l)))) else {
        return Ok(());
    };
    let d2 = Arc::clone(d);
    let scope = tokio::task::spawn_blocking(move || l.scope(&d2, false))
        .await
        .map_err(op_err)?
        .map_err(OpError::new)?;
    if scope.paths.contains(path) {
        return Ok(());
    }
    Err(outside(p, op, &format!("'{}'", d.print(path))))
}

fn outside(p: &PeerSession, op: Op, what: &str) -> OpError {
    OpError::new(format!(
        "peer {} may not use {}: {what} is outside its lease",
        p.peer.short(),
        op.name()
    ))
}

/// `InventoryWatch` on a lease session (concern 179 (c); `docs/m6-design.md`
/// §3.3): the borrower sees only its lease set (the closure of what it
/// imported, adopted or built under the lease), as a full snapshot first
/// and then the paths that joined or left it, whenever the lease set or
/// the store changes; an empty entry every [`WATCH_HEARTBEAT`]. The epoch
/// is new for every watch, so a reconnecting borrower always gets a
/// snapshot. No chunk samples (the lender's hello offers none to a lease).
/// Ends when the lease does.
pub(crate) async fn watch(
    d: &Arc<Daemon>,
    l: &Arc<Lent>,
    body: &[u8],
    out: &mut StreamWriter<NarSink>,
) -> Result<(), OpError> {
    use std::hash::BuildHasher;
    let req = WatchRequest::decode(body).map_err(op_err)?;
    let epoch = std::collections::hash_map::RandomState::new().hash_one((
        &l.id,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |t| t.as_nanos()),
    ));
    let mut sent: BTreeSet<StorePath> = BTreeSet::new();
    let mut seq = 0u64;
    let mut seen: Option<(u64, u64)> = None;
    let mut last_sent = tokio::time::Instant::now();
    loop {
        if seen.is_some() {
            tokio::time::sleep(crate::peer_ops::WATCH_TICK).await;
        }
        if !l.live() {
            return Ok(());
        }
        let now_gen = (
            l.generation.load(Ordering::SeqCst),
            d.store.inventory_generation(),
        );
        let first = seen.is_none();
        let mut entry = None;
        if seen != Some(now_gen) {
            seen = Some(now_gen);
            let (d2, l2) = (Arc::clone(d), Arc::clone(l));
            let visible: BTreeSet<StorePath> = tokio::task::spawn_blocking(move || {
                let scope = l2.scope(&d2, false)?;
                Ok::<_, String>(
                    scope
                        .paths
                        .iter()
                        .filter(|p| d2.valid_record(p).is_ok_and(|r| r.is_some()))
                        .cloned()
                        .collect(),
                )
            })
            .await
            .map_err(op_err)?
            .map_err(OpError::new)?;
            let added: Vec<StorePath> = if first {
                visible.iter().cloned().collect()
            } else {
                visible.difference(&sent).cloned().collect()
            };
            let removed: Vec<StorePath> = if first {
                Vec::new()
            } else {
                sent.difference(&visible).cloned().collect()
            };
            if first || !added.is_empty() || !removed.is_empty() {
                seq += 1;
                let roots = if req.roots {
                    let (d2, a) = (Arc::clone(d), added.clone());
                    tokio::task::spawn_blocking(move || crate::cas_sync::roots_of(&d2, &a))
                        .await
                        .map_err(op_err)?
                } else {
                    Vec::new()
                };
                entry = Some(InventoryDelta {
                    epoch,
                    seq,
                    full: first,
                    added,
                    removed,
                    roots,
                });
            }
            sent = visible;
        }
        let inventory = match entry {
            Some(e) => e,
            None if last_sent.elapsed() >= WATCH_HEARTBEAT => InventoryDelta {
                epoch,
                seq,
                ..InventoryDelta::default()
            },
            None => continue,
        };
        if first {
            tracing::debug!(
                "lease {} inventory watch: {} paths",
                l.id,
                inventory.added.len()
            );
        }
        let e = WatchEntry {
            inventory,
            samples: req.samples.then(SampleDelta::default),
            roots: req.roots,
        };
        out.record(&e.encode()).await.map_err(op_err)?;
        out.flush().await.map_err(op_err)?;
        last_sent = tokio::time::Instant::now();
    }
}

/// A lease session's CAS read (`CasManifests`, `CasFetch*`) stays within
/// its lease set: paths in its closure, objects named by their manifests.
pub(crate) async fn check_read(
    d: &Arc<Daemon>,
    p: &Arc<PeerSession>,
    l: &Arc<Lent>,
    op: Op,
    body: &[u8],
) -> Result<(), OpError> {
    let keys = op != Op::CasManifests;
    let (d2, l2) = (Arc::clone(d), Arc::clone(l));
    let scope = tokio::task::spawn_blocking(move || l2.scope(&d2, keys))
        .await
        .map_err(op_err)?
        .map_err(OpError::new)?;
    let mut r = Reader::new(body);
    match op {
        Op::CasManifests => {
            let paths = r.paths().map_err(op_err)?;
            if let Some(x) = paths.iter().find(|x| !scope.paths.contains(*x)) {
                return Err(outside(p, op, &format!("'{}'", d.print(x))));
            }
        }
        Op::CasFetch | Op::CasFetchStream => {
            let want = r.keys().map_err(op_err)?;
            let have = scope.keys.as_ref();
            if want.iter().any(|k| !have.is_some_and(|h| h.contains(k))) {
                return Err(outside(p, op, "an object"));
            }
        }
        _ => return Err(outside(p, op, "the operation")),
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Borrower

/// One lease this daemon borrowed: executor `lease:<id>`.
#[derive(Debug)]
pub(crate) struct Borrowed {
    id: String,
    /// 1 (`ekalease1`) or 2.
    kind: u8,
    lender: String,
    trust: MachineTrust,
    expiry: u64,
    state: Mutex<LeaseState>,
    /// The lender's counters, from the last poll.
    usage: Mutex<Option<Usage>>,
    /// The lender's `LeaseEnding` (§3.2): nothing new is placed here.
    ending: std::sync::atomic::AtomicBool,
    target: PeerTarget,
    connector: IrohConnector,
}

impl Borrowed {
    fn state(&self) -> LeaseState {
        let s = *self.state.lock();
        if !s.ended() && unix_now() >= self.expiry {
            LeaseState::Expired
        } else {
            s
        }
    }

    /// The executor's gate: may `job` be placed here now (§3.2)?
    pub(crate) fn placeable(&self, job: &JobShape) -> bool {
        placeable(
            self.state() == LeaseState::Active && !self.ending.load(Ordering::SeqCst),
            plib::until(self.expiry),
            job.est,
        )
    }
}

/// What the borrower keeps of a lease's terms.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Terms {
    jobs: u32,
    systems: Vec<String>,
    features: Vec<String>,
    keys: Vec<String>,
}

fn parse_trust(t: Option<&str>) -> Result<MachineTrust, String> {
    match t.map(str::trim).filter(|t| !t.is_empty()) {
        None => Ok(MachineTrust::Verified),
        Some(t) => MachineTrust::parse(t).ok_or_else(|| {
            format!(
                "unknown trust class '{t}' (want verified, untrusted, trusted or trusted-unsigned)"
            )
        }),
    }
}

/// The dial target and connector of a ticket.
async fn dial(d: &Arc<Daemon>, t: &AnyTicket) -> Result<(PeerTarget, IrohConnector), String> {
    match t {
        AnyTicket::V2(t) => Ok((
            PeerTarget {
                node: t.node,
                addrs: t.addrs.clone(),
                relay: t.relays.first().and_then(|r| r.parse().ok()),
            },
            d.mesh.connector(),
        )),
        AnyTicket::V1(t) => {
            let ep = d
                .mesh
                .connector()
                .endpoint()
                .await
                .map_err(|e| e.to_string())?;
            let secret = t.secret_bytes()?;
            Ok((
                PeerTarget {
                    node: t.addr.id,
                    addrs: t.addr.ip_addrs().copied().collect(),
                    relay: t.addr.relay_urls().next().cloned(),
                },
                plib::ekalease1_connector(ep, secret),
            ))
        }
    }
}

/// `ekabuild lease accept`.
async fn accept(d: &Arc<Daemon>, req: AdminRequest) -> Result<serde_json::Value, String> {
    let AdminRequest::Accept {
        ticket,
        trust,
        speed,
        key,
    } = req
    else {
        return Err("internal error: not an accept request".into());
    };
    let t = AnyTicket::decode(&ticket)?;
    if t.expiry() <= unix_now() {
        return Err(format!("this lease expired at {}", t.expiry()));
    }
    let trust = parse_trust(trust.as_deref())?;
    let speed = speed.unwrap_or(1.0);
    if speed.is_nan() || speed <= 0.0 {
        return Err("--speed must be positive".into());
    }
    let id = match &t {
        AnyTicket::V2(t) => t.id.to_string(),
        // ekapkgs tickets have no id: the secret's hash names it.
        AnyTicket::V1(t) => {
            data_encoding::HEXLOWER.encode(&blake3::hash(&t.secret_bytes()?).as_bytes()[..16])
        }
    };
    if let Some(b) = d.mesh.leases.borrowed.lock().get(&id)
        && !b.state().ended()
    {
        return Err(format!("lease {id} is accepted already"));
    }
    let (target, connector) = dial(d, &t).await?;
    let (expiry, terms) = match &t {
        AnyTicket::V2(tk) => {
            let r = plib::redeem(
                &connector,
                &target,
                &RedeemRequest {
                    id: id.clone(),
                    secret: BASE64URL_NOPAD.encode(&tk.secret),
                },
            )
            .await?;
            if r.status != RedeemStatus::Ok {
                return Err(r.status.message().to_owned());
            }
            let mut keys = r.signing_keys;
            if keys.is_empty() {
                keys.extend(tk.signing_key.clone());
            }
            (
                r.expiry,
                Terms {
                    jobs: r.limits.jobs.max(1),
                    systems: r.systems,
                    features: r.features,
                    keys,
                },
            )
        }
        AnyTicket::V1(tk) => {
            // Redeems on connecting; the lender's messages are ekapkgs's.
            connector
                .connection(&target)
                .await
                .map_err(|e| e.to_string())?;
            (
                tk.expires_at,
                Terms {
                    jobs: tk.jobs.max(1),
                    systems: tk.systems.clone(),
                    features: tk.features.clone(),
                    keys: Vec::new(),
                },
            )
        }
    };
    let mut terms = terms;
    if let Some(k) = key {
        terms.keys = vec![k];
    }
    if trust == MachineTrust::Trusted && terms.keys.is_empty() {
        return Err(
            "--trust trusted needs the lender's signing key (in the ticket, or --key NAME:KEY)"
                .into(),
        );
    }
    let row = BorrowedRow {
        id: id.clone(),
        ticket: ticket.trim().to_owned(),
        lender: target.node.to_string(),
        expiry,
        trust: trust.as_str().to_owned(),
        speed: f64::from(speed),
        terms: serde_json::to_string(&terms).unwrap_or_default(),
        state: LeaseState::Active.as_str().to_owned(),
        accepted: unix_now(),
    };
    let d2 = Arc::clone(d);
    let row2 = row.clone();
    tokio::task::spawn_blocking(move || d2.store.lease_put_borrowed(row2))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let kind = if matches!(t, AnyTicket::V1(_)) { 1 } else { 2 };
    add_borrowed(d, row, kind, target, connector, terms, speed)?;
    Ok(json!({
        "id": id,
        "executor": format!("lease:{id}"),
        "kind": if kind == 1 { "ekalease1" } else { "ekalease2" },
        "expiry": expiry,
        "trust": trust.as_str(),
    }))
}

/// After a restart: the executor of a lease accepted before.
async fn resume_borrowed(d: &Arc<Daemon>, r: BorrowedRow) -> Result<(), String> {
    let t = AnyTicket::decode(&r.ticket)?;
    let (target, connector) = dial(d, &t).await?;
    let terms: Terms = serde_json::from_str(&r.terms).map_err(|e| e.to_string())?;
    let kind = if matches!(t, AnyTicket::V1(_)) { 1 } else { 2 };
    let speed = r.speed as f32;
    add_borrowed(d, r, kind, target, connector, terms, speed)
}

fn add_borrowed(
    d: &Arc<Daemon>,
    r: BorrowedRow,
    kind: u8,
    target: PeerTarget,
    connector: IrohConnector,
    terms: Terms,
    speed: f32,
) -> Result<(), String> {
    let trust = MachineTrust::parse(&r.trust).unwrap_or(MachineTrust::Verified);
    let b = Arc::new(Borrowed {
        id: r.id.clone(),
        kind,
        lender: r.lender.clone(),
        trust,
        expiry: r.expiry,
        state: Mutex::new(LeaseState::parse(&r.state).unwrap_or(LeaseState::Active)),
        usage: Mutex::new(None),
        ending: std::sync::atomic::AtomicBool::new(false),
        target: target.clone(),
        connector: connector.clone(),
    });
    let gate = Arc::clone(&b);
    d.builds().remotes.add_dynamic(
        crate::remote::DynamicMachine {
            kind: crate::remote::DynamicKind::Lease,
            id: r.id.clone(),
            target,
            connector,
            systems: terms.systems.iter().cloned().collect(),
            features: terms.features.iter().cloned().collect(),
            mandatory_features: std::collections::BTreeSet::new(),
            jobs: terms.jobs,
            speed,
            trust,
            keys: terms.keys,
            // ekapkgs's lender holds at most 2·jobs + 2 sessions.
            transfer_connections: (kind == 1).then_some(1),
            gate: Arc::new(move |job: &JobShape| gate.placeable(job)),
            direct_fetch: true,
            extra: None,
        },
        false,
    )?;
    d.mesh
        .leases
        .borrowed
        .lock()
        .insert(r.id.clone(), Arc::clone(&b));
    tracing::info!(
        "lease {} from {} added as executor lease:{} ({trust:?})",
        r.id,
        short(&r.lender),
        r.id
    );
    tokio::spawn(monitor(Arc::downgrade(d), b));
    Ok(())
}

/// Set a borrowed lease's state; retire its executor when it ends.
fn set_borrowed(d: &Arc<Daemon>, b: &Borrowed, state: LeaseState) {
    {
        let mut s = b.state.lock();
        if *s == state || s.ended() {
            return;
        }
        *s = state;
    }
    if let Err(e) = d.store.lease_set_borrowed_state(&b.id, state.as_str()) {
        tracing::warn!("persisting borrowed lease {}: {e}", b.id);
    }
    if state.ended() {
        d.builds()
            .remotes
            .remove_dynamic(crate::remote::DynamicKind::Lease, &b.id);
    }
    tracing::info!("borrowed lease {} is {}", b.id, state.as_str());
}

/// Follow a borrowed lease until it ends: expiry, and (ekalease2) the
/// lender's state, long-polled so that a revocation, drain or
/// `LeaseEnding` is pushed (§3.2); an older lender, which answers at
/// once, is asked every [`POLL`].
async fn monitor(weak: Weak<Daemon>, b: Arc<Borrowed>) {
    let mut known: Option<StatusReply> = None;
    let mut first = true;
    loop {
        let t0 = tokio::time::Instant::now();
        if b.kind != 2 || first {
            first = false;
            tokio::time::sleep(POLL.min(plib::until(b.expiry).max(Duration::from_millis(100))))
                .await;
        }
        let Some(d) = weak.upgrade() else {
            return;
        };
        let s = b.state();
        if s.ended() {
            // Expired (or ended elsewhere): make it stick.
            let d2 = Arc::clone(&d);
            let b2 = Arc::clone(&b);
            let _ = tokio::task::spawn_blocking(move || set_borrowed(&d2, &b2, s)).await;
            return;
        }
        if b.kind != 2 {
            continue;
        }
        drop(d);
        let wait = plib::until(b.expiry).max(Duration::from_millis(100));
        let r = match &known {
            Some(k) => plib::lease_status_wait(&b.connector, &b.target, k, wait).await,
            None => plib::lease_status(&b.connector, &b.target).await,
        };
        let Some(d) = weak.upgrade() else {
            return;
        };
        match r {
            Ok(r) => {
                *b.usage.lock() = Some(r.usage);
                if r.ending && !b.ending.swap(true, Ordering::SeqCst) {
                    tracing::info!(
                        "borrowed lease {} is ending: nothing new is placed on it",
                        b.id
                    );
                }
                known = Some(r.clone());
                let next = match r.state {
                    LeaseState::Draining if s == LeaseState::Active => Some(r.state),
                    LeaseState::Revoked | LeaseState::Expired => Some(r.state),
                    _ => None,
                };
                if let Some(n) = next {
                    let d2 = Arc::clone(&d);
                    let b2 = Arc::clone(&b);
                    let _ = tokio::task::spawn_blocking(move || set_borrowed(&d2, &b2, n)).await;
                }
            }
            Err(e) => {
                tracing::debug!("status of lease {}: {e}", b.id);
                known = None;
            }
        }
        // An older lender (or an error) answers at once: not faster than
        // every `POLL`.
        let spent = t0.elapsed();
        if spent < POLL {
            tokio::time::sleep(POLL - spent).await;
        }
    }
}

// ---------------------------------------------------------------------
// `ekabuild lease`

/// `LeaseAdmin`: trusted socket clients only.
pub(crate) async fn admin(
    d: &Arc<Daemon>,
    caller: Caller<'_>,
    body: &[u8],
) -> Result<Vec<u8>, OpError> {
    if caller.peer.is_some() || !caller.trusted {
        return Err(OpError::new(
            "ekabuild lease needs a trusted user of this daemon",
        ));
    }
    let req: AdminRequest =
        serde_json::from_slice(body).map_err(|e| op_err(format!("invalid LeaseAdmin: {e}")))?;
    let out = match req {
        r @ AdminRequest::Issue { .. } => issue(d, r).await,
        r @ AdminRequest::Accept { .. } => accept(d, r).await,
        AdminRequest::List => Ok(list(d)),
        AdminRequest::Revoke { id } => revoke(d, &id, false).await,
        AdminRequest::Drain { id } => revoke(d, &id, true).await,
    }
    .map_err(OpError::new)?;
    serde_json::to_vec(&out).map_err(op_err)
}

fn list(d: &Arc<Daemon>) -> serde_json::Value {
    let now = unix_now();
    let lent: Vec<serde_json::Value> = d
        .mesh
        .leases
        .lent
        .lock()
        .values()
        .map(|l| {
            json!({
                "id": l.id,
                "state": l.state().as_str(),
                "expiry": l.expiry,
                "remaining": l.expiry.saturating_sub(now),
                "node": l.node(),
                "limits": l.limits,
                "systems": l.systems,
                "features": l.features,
                "leaseSet": l.roots.lock().len(),
                "usage": l.usage(),
            })
        })
        .collect();
    let borrowed: Vec<serde_json::Value> = d
        .mesh
        .leases
        .borrowed
        .lock()
        .values()
        .map(|b| {
            json!({
                "id": b.id,
                "executor": format!("lease:{}", b.id),
                "kind": if b.kind == 1 { "ekalease1" } else { "ekalease2" },
                "lender": b.lender,
                "state": b.state().as_str(),
                "expiry": b.expiry,
                "remaining": b.expiry.saturating_sub(now),
                "trust": b.trust.as_str(),
                "usage": *b.usage.lock(),
            })
        })
        .collect();
    json!({ "lent": lent, "borrowed": borrowed, "endingWindow": ENDING_WINDOW.as_secs() })
}

/// `revoke` (or `drain`) on either side.
async fn revoke(d: &Arc<Daemon>, id: &str, drain: bool) -> Result<serde_json::Value, String> {
    let id = id
        .parse::<LeaseId>()
        .map(|i| i.to_string())
        .unwrap_or_else(|_| id.trim().trim_start_matches("lease:").to_owned());
    if let Some(l) = d.mesh.leases.get(&id) {
        if l.state().ended() {
            return Err(format!("lease {id} has ended already"));
        }
        let d2 = Arc::clone(d);
        let l2 = Arc::clone(&l);
        tokio::task::spawn_blocking(move || {
            if drain {
                let mut st = l2.st.lock();
                if st.state == LeaseState::Open {
                    // Nobody redeemed it: nothing to drain, it just ends.
                    st.state = LeaseState::Revoked;
                } else {
                    st.state = LeaseState::Draining;
                }
                drop(st);
                l2.changed.notify_waiters();
                persist(&d2, &l2);
                d2.mesh.leases.refresh_admission();
            } else {
                end_lent(&d2, &l2, LeaseState::Revoked);
            }
        })
        .await
        .map_err(|e| e.to_string())?;
        return Ok(json!({ "id": id, "side": "lender", "state": l.state().as_str() }));
    }
    let b = d.mesh.leases.borrowed.lock().get(&id).cloned();
    let Some(b) = b else {
        return Err(format!("no lease {id} here"));
    };
    if b.state().ended() {
        return Err(format!("lease {id} has ended already"));
    }
    if !drain && b.kind == 2 {
        // Tell the lender (best effort): it ends the lease and closes
        // its connections.
        let rel = serde_json::to_vec(&json!({ "release": true })).unwrap_or_default();
        if let Err(e) = release(&b, &rel).await {
            tracing::warn!("lease {id}: the lender was not told: {e}");
        }
    }
    let state = if drain {
        LeaseState::Draining
    } else {
        LeaseState::Revoked
    };
    let d2 = Arc::clone(d);
    let b2 = Arc::clone(&b);
    tokio::task::spawn_blocking(move || set_borrowed(&d2, &b2, state))
        .await
        .map_err(|e| e.to_string())?;
    Ok(json!({ "id": id, "side": "borrower", "state": b.state().as_str() }))
}

/// `LeaseStatus` with a body, on a fresh session.
async fn release(b: &Borrowed, body: &[u8]) -> Result<(), String> {
    use ekabuild_wire::client::{WorkerClient, WorkerClientConfig};
    let (send, recv, _c) = b
        .connector
        .open(&b.target)
        .await
        .map_err(|e| e.to_string())?;
    let mut cfg = WorkerClientConfig::new(ekabuild_core::StoreDir::default());
    cfg.version = cfg
        .version
        .with_features([ekabuild_wire::version::FEATURE_EKABUILD_PEER]);
    let mut c = tokio::time::timeout(
        Duration::from_secs(30),
        WorkerClient::handshake(recv, send, cfg),
    )
    .await
    .map_err(|_| "no handshake".to_owned())?
    .map_err(|e| e.to_string())?;
    c.private_call(Op::LeaseStatus, body, 1 << 20)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn lent(cpu_seconds: u64, cpu_usec: u64, expiry: u64) -> Lent {
        let limits = Limits {
            jobs: 1,
            cpu_seconds,
            ..Limits::default()
        };
        let usage = Usage {
            cpu_usec,
            ..Usage::default()
        };
        Lent::from_row(
            LentRow {
                id: "l1".into(),
                secret_hash: [0; 32],
                created: 0,
                expiry,
                limits: serde_json::to_string(&limits).unwrap(),
                systems: "[]".into(),
                features: "[]".into(),
                redeemed_by: Some("node".into()),
                attempts: 0,
                state: "active".into(),
                usage: serde_json::to_string(&usage).unwrap(),
            },
            Vec::new(),
        )
    }

    /// `--cpu`: once the lease's builds used its CPU time, no new build is
    /// taken (reads go on) and the lease reports `LeaseEnding`.
    #[test]
    fn cpu_seconds_limit_new_builds() {
        let later = unix_now() + 3600;
        let fresh = lent(2, 1_500_000, later);
        assert!(fresh.authorize(Op::BuildPathsWithResults).is_ok());
        assert!(!fresh.reply().ending);
        fresh.add_cpu(600_000);
        let e = fresh.authorize(Op::BuildPathsWithResults).unwrap_err();
        assert_eq!(
            e,
            "lease l1 has used its 2 s of CPU time: it takes no new builds"
        );
        assert!(fresh.authorize(Op::NarFromPath).is_ok());
        assert!(fresh.reply().ending);
        // No limit: counted only.
        let free = lent(0, u64::MAX / 2, later);
        assert!(free.authorize(Op::BuildDerivation).is_ok());
        // Older rows have no `cpu_seconds`.
        let old: Limits = serde_json::from_str(
            r#"{"jobs":1,"cores":0,"disk":0,"max_silent_time":0,"timeout":0,"max_log_size":0}"#,
        )
        .unwrap();
        assert_eq!(old.cpu_seconds, 0);
    }

    /// `LeaseEnding` in the last [`ENDING_WINDOW`].
    #[test]
    fn ending_window() {
        assert!(!lent(0, 0, unix_now() + 3600).reply().ending);
        assert!(lent(0, 0, unix_now() + 60).reply().ending);
    }
}
