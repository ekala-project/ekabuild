//! Peer sessions: identity, authorisation and quotas
//! (`docs/m6-design.md` §8.2, §8.3, M6 WP2).
//!
//! A worker-protocol session that arrived over iroh ([`crate::mesh`])
//! carries a [`Peer`]: the authenticated node id, the roles `peer-allow`
//! gives it here, and (M6b) the lease it redeemed. A peer is **never a
//! trusted user** (§8.2): its session is untrusted for every upstream rule
//! (restricted settings ignored, `dontCheckSigs` cleared, input-addressed
//! `BuildDerivation` refused), and on top of that:
//!
//! - every operation needs a role ([`need`], the table below), checked
//!   after `startWork` ([`ekabuild_wire::daemon::OpHandler::authorize`]),
//!   so a refusal is a recoverable error;
//! - imports (`AddToStore*`, `AddMultipleToStore`, `RegisterDrvOutput`,
//!   `CasAdoptPaths`) need a content address or a signature by a key in
//!   this daemon's `trusted-public-keys`, whatever `require-sigs` says;
//! - the `ekabuild-cas-1`, `ekabuild-cas-stream-1` and `ekabuild-peer-1`
//!   operations, trusted-only for socket clients (concern 154), are open
//!   to peers with the right role.
//! - fixed-output and impure builds run in their own network namespace
//!   with `pasta`, or are refused (`fod-network`, M6 §8.4, concern 196).
//!
//! | Need | Operations |
//! |---|---|
//! | any role | `SetOptions`, `SyncWithGC`, `PeerHello`, `Ping`, `PeerGrant`, `LeaseRedeem`, `LeaseStatus`, `DialinJoin` |
//! | `build` or `serve` | path metadata (`IsValidPath`, `QueryPathInfo`, `QueryValidPaths`, …), `QueryMissing`, `NarFromPath`, `AddTempRoot(s)`, `CasMissing` |
//! | `build` | `AddToStore`, `AddTextToStore`, `AddToStoreNar`, `AddMultipleToStore`, `BuildPaths`, `BuildPathsWithResults`, `BuildDerivation`, `EnsurePath`, `RegisterDrvOutput`, `CasPushPack`, `CasPushStream`, `CasAdoptPaths`, `CasStage` |
//! | `serve` | `QueryAllValidPaths`, `CasManifests`, `CasFetch`, `CasFetchStream`, `CasDeltas`, `CasSync`, `InventorySince`, `InventoryWatch` |
//! | `orchestrate` | `PeerFetch` |
//! | never | `AddIndirectRoot`, `AddPermRoot`, `FindRoots`, `CollectGarbage`, `OptimiseStore`, `VerifyStore`, `AddSignatures`, `AddBuildLog`, `QueryActiveBuilds`, and the recursive-Nix and removed operations |
//!
//! `build` includes the reads a build needs (an orchestrator probes,
//! pins and copies back outputs by NAR); `serve` adds enumerating the
//! store and reading its objects. `orchestrate` lets a node have this
//! daemon fetch paths directly from another peer (`PeerFetch`), and makes
//! the grants it signs honoured here (§4.2, [`crate::peer_fetch`]).
//!
//! **Grants** (§4.2). A session that presented a valid grant
//! ([`PeerSession::grant`]) may also read the granted paths' manifests and
//! the objects they name (`CasManifests`, `CasFetch`, `CasFetchStream`),
//! nothing else, whatever its roles. A node with no `peer-allow` entry is
//! admitted only for that, when some node here has `orchestrate`
//! ([`crate::mesh`]).
//!
//! **Quotas** (§8.3), per peer node over all its sessions and
//! connections: at most `peer-max-streams` concurrent sessions
//! ([`PeerState::sessions`]; QUIC already caps one connection), at most
//! `peer-max-ops` operations started per minute, and at most
//! `peer-pending-quota` bytes of pushed CAS objects not yet adopted
//! ([`PeerSession::reserve`]). Bytes a session pushed are released when
//! one of its `CasAdoptPaths` adopts a path, or `remote-pin-lease` after
//! it ends (when its pending objects lose their temp roots).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ekabuild_config::{PeerRole, PeerSettings};
use ekabuild_wire::worker::Op;
use parking_lot::Mutex;
use tokio::sync::Semaphore;
use tokio::time::Instant;

/// What an operation needs from a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Need {
    /// Any admitted peer.
    Any,
    /// `build` or `serve`.
    Read,
    Build,
    Serve,
    /// `PeerFetch`.
    Orchestrate,
    /// Never: trusted-user powers, or operations peers have no use for.
    Never,
}

/// The table of the module docs.
pub(crate) fn need(op: Op) -> Need {
    use Op::*;
    match op {
        SetOptions | SyncWithGC | PeerHello | Ping | PeerGrant | LeaseRedeem | LeaseStatus
        | DialinJoin => Need::Any,
        PeerFetch => Need::Orchestrate,
        IsValidPath
        | QueryReferrers
        | QueryDeriver
        | QueryDerivationOutputs
        | QueryDerivationOutputNames
        | QueryPathInfo
        | QueryPathInfos
        | QueryPathFromHashPart
        | QuerySubstitutablePathInfo
        | QuerySubstitutablePathInfos
        | QueryValidPaths
        | QuerySubstitutablePaths
        | QueryValidDerivers
        | QueryDerivationOutputMap
        | QueryRealisation
        | QueryMissing
        | NarFromPath
        | AddTempRoot
        | AddTempRoots
        | CasMissing => Need::Read,
        AddToStore
        | AddTextToStore
        | AddToStoreNar
        | AddMultipleToStore
        | BuildPaths
        | BuildPathsWithResults
        | BuildDerivation
        | EnsurePath
        | RegisterDrvOutput
        | CasPushPack
        | CasPushStream
        | CasAdoptPaths
        | CasStage
        | ReserveSlot
        | ReserveCancel
        | ReserveStatus
        | ReserveBind => Need::Build,
        QueryAllValidPaths | CasManifests | CasFetch | CasFetchStream | CasDeltas | CasSync
        | InventorySince | InventoryWatch => Need::Serve,
        AddIndirectRoot | AddPermRoot | FindRoots | CollectGarbage | OptimiseStore
        | VerifyStore | AddSignatures | AddBuildLog | QueryActiveBuilds | SubmitOutput
        | AddToStoreScanning | HasSubstitutes | QueryPathHash | QueryReferences | ExportPath
        | QueryFailedPaths | ClearFailedPaths | ImportPaths | LeaseAdmin | DialinAdmin => {
            Need::Never
        }
        // Experimental tree uploads are for socket clients (M7f WP17).
        TreesMissing | TreesPush | TreesAdd => Need::Never,
    }
}

/// Per-node state shared by all of a peer's sessions.
#[derive(Debug)]
pub(crate) struct PeerState {
    /// Concurrent sessions (`peer-max-streams`).
    pub(crate) sessions: Arc<Semaphore>,
    /// Pushed CAS bytes not yet adopted (`peer-pending-quota`).
    pending: AtomicU64,
    /// Operations started in the current minute (`peer-max-ops`).
    ops: Mutex<(Instant, u64)>,
    /// One of its sessions presented a valid grant (§4.2): a node without
    /// a `peer-allow` entry stays admitted.
    granted: std::sync::atomic::AtomicBool,
}

impl PeerState {
    pub(crate) fn granted(&self) -> bool {
        self.granted.load(Ordering::SeqCst)
    }
}

/// The per-node states of the daemon's peers, and the quotas.
#[derive(Debug)]
pub(crate) struct PeerRegistry {
    states: Mutex<HashMap<String, Arc<PeerState>>>,
    max_sessions: u32,
    pending_quota: u64,
    max_ops: u64,
}

impl PeerRegistry {
    pub(crate) fn new(s: &PeerSettings) -> Self {
        Self {
            states: Mutex::new(HashMap::new()),
            max_sessions: s.max_streams.max(1),
            pending_quota: s.pending_quota,
            max_ops: s.max_ops_per_minute,
        }
    }

    fn state(&self, node: &str) -> Arc<PeerState> {
        Arc::clone(
            self.states
                .lock()
                .entry(node.to_owned())
                .or_insert_with(|| {
                    Arc::new(PeerState {
                        sessions: Arc::new(Semaphore::new(self.max_sessions as usize)),
                        pending: AtomicU64::new(0),
                        ops: Mutex::new((Instant::now(), 0)),
                        granted: std::sync::atomic::AtomicBool::new(false),
                    })
                }),
        )
    }

    /// A session for `node` with `roles` (and a lease, M6b), or `None`
    /// if the node already has `peer-max-streams` sessions open.
    pub(crate) fn open(
        self: &Arc<Self>,
        node: &str,
        roles: BTreeSet<PeerRole>,
        lease: Option<String>,
    ) -> Option<Arc<PeerSession>> {
        let state = self.state(node);
        let permit = Arc::clone(&state.sessions).try_acquire_owned().ok()?;
        Some(Arc::new(PeerSession {
            peer: Peer {
                node: node.to_owned(),
                roles,
                lease,
            },
            state,
            registry: Arc::clone(self),
            mine: AtomicU64::new(0),
            grant: Mutex::new(None),
            lent: std::sync::OnceLock::new(),
            conn: std::sync::OnceLock::new(),
            _permit: permit,
        }))
    }

    /// Pending bytes of `node` (tests, status).
    #[cfg(test)]
    pub(crate) fn pending(&self, node: &str) -> u64 {
        self.state(node).pending.load(Ordering::SeqCst)
    }
}

/// Who a peer session is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Peer {
    /// The authenticated node id (lowercase hex).
    pub(crate) node: String,
    /// Its roles here (`peer-allow`).
    pub(crate) roles: BTreeSet<PeerRole>,
    /// The lease it redeemed (M6b; `serve` is then scoped to the lease
    /// set). Always `None` until leases exist.
    pub(crate) lease: Option<String>,
}

impl Peer {
    /// The node id as messages show it.
    pub(crate) fn short(&self) -> &str {
        &self.node[..self.node.len().min(10)]
    }

    pub(crate) fn has(&self, role: PeerRole) -> bool {
        self.roles.contains(&role)
    }

    /// Whether the roles allow `op` ([`need`]); the refusal message
    /// otherwise.
    pub(crate) fn may(&self, op: Op) -> Result<(), String> {
        let ok = match need(op) {
            Need::Any => true,
            Need::Read => self.has(PeerRole::Build) || self.has(PeerRole::Serve),
            Need::Build => self.has(PeerRole::Build),
            Need::Serve => self.has(PeerRole::Serve),
            Need::Orchestrate => self.has(PeerRole::Orchestrate),
            Need::Never => {
                return Err(format!(
                    "peer {} may not use {}: peers are never trusted users",
                    self.short(),
                    op.name()
                ));
            }
        };
        if ok {
            return Ok(());
        }
        let roles = match need(op) {
            Need::Read => "the 'build' or 'serve' role",
            Need::Build => "the 'build' role",
            Need::Serve => "the 'serve' role",
            _ => "the 'orchestrate' role",
        };
        Err(format!(
            "peer {} may not use {}: it needs {roles} here",
            self.short(),
            op.name()
        ))
    }

    /// The role names, as `PeerHello` reports them.
    pub(crate) fn role_names(&self) -> Vec<String> {
        self.roles.iter().map(|r| r.as_str().to_owned()).collect()
    }
}

/// What a grant presented on a session lets it read (§4.2): the granted
/// paths valid here, and the objects their manifests name.
#[derive(Debug, Default)]
pub(crate) struct GrantScope {
    pub(crate) paths: BTreeSet<ekabuild_core::StorePath>,
    pub(crate) keys: std::collections::HashSet<ekabuild_wire::cas::ObjectKey>,
    /// Unix seconds.
    pub(crate) expiry: u64,
}

/// Operations a grant opens (on its paths and their objects only).
pub(crate) fn granted_op(op: Op) -> bool {
    matches!(
        op,
        Op::CasManifests | Op::CasFetch | Op::CasFetchStream | Op::CasDeltas | Op::CasSync
    )
}

/// Reads a lease opens on its lease set (`docs/m6-design.md` §3.3):
/// manifests and objects, not deltas.
pub(crate) fn lease_op(op: Op) -> bool {
    matches!(op, Op::CasManifests | Op::CasFetch | Op::CasFetchStream)
}

/// One session of a peer: its identity, and its share of the node's
/// quotas. Holding it holds one of the node's `peer-max-streams`.
#[derive(Debug)]
pub(crate) struct PeerSession {
    pub(crate) peer: Peer,
    state: Arc<PeerState>,
    registry: Arc<PeerRegistry>,
    /// Pending bytes this session reserved.
    mine: AtomicU64,
    /// The grant this session presented (§4.2).
    grant: Mutex<Option<Arc<GrantScope>>>,
    /// The lease this session's node redeemed (M6b, [`crate::lease`]).
    lent: std::sync::OnceLock<Arc<crate::lease::Lent>>,
    /// The iroh connection the session arrived on (a dial-in builder's
    /// join keeps it, `crate::dialin`).
    conn: std::sync::OnceLock<iroh::endpoint::Connection>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl PeerSession {
    /// The session's grant, if it presented one that has not expired.
    pub(crate) fn grant(&self) -> Option<Arc<GrantScope>> {
        let g = self.grant.lock().clone()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        (g.expiry + ekabuild_wire::peer::GRANT_SKEW.as_secs() >= now).then_some(g)
    }

    /// The node's shared state (the admission check of nodes without a
    /// `peer-allow` entry: [`PeerState::granted`]).
    pub(crate) fn node_state(&self) -> Arc<PeerState> {
        Arc::clone(&self.state)
    }

    /// The lease the session works under, if any.
    pub(crate) fn lent(&self) -> Option<&Arc<crate::lease::Lent>> {
        self.lent.get()
    }

    /// The connection the session arrived on.
    pub(crate) fn conn(&self) -> Option<&iroh::endpoint::Connection> {
        self.conn.get()
    }

    /// Record the connection the session arrived on.
    pub(crate) fn set_conn(&self, c: iroh::endpoint::Connection) {
        let _ = self.conn.set(c);
    }

    /// Bind the session to its node's lease.
    pub(crate) fn set_lent(&self, l: Arc<crate::lease::Lent>) {
        let _ = self.lent.set(l);
    }

    /// For a CAS read a lease opens: the lease whose set the arguments
    /// must stay in (the roles do not allow it, and no grant was
    /// presented).
    pub(crate) fn lease_scoped(&self, op: Op) -> Option<&Arc<crate::lease::Lent>> {
        if !lease_op(op) || self.peer.may(op).is_ok() || self.grant().is_some() {
            return None;
        }
        self.lent()
    }

    /// Record a verified grant (a later one replaces it).
    pub(crate) fn set_grant(&self, g: GrantScope) {
        *self.grant.lock() = Some(Arc::new(g));
        self.state.granted.store(true, Ordering::SeqCst);
    }

    /// Whether the session may use `op`: by its roles, or for the reads a
    /// grant or a lease opens (their arguments are checked against the
    /// grant or the lease set by the operation itself, [`Self::scoped`],
    /// [`Self::lease_scoped`]).
    pub(crate) fn may(&self, op: Op) -> Result<(), String> {
        self.peer.may(op).or_else(|e| {
            // A lease session watches its lease set's inventory
            // (`crate::lease::watch`, concern 179 (c)).
            let lease_watch = op == Op::InventoryWatch && self.lent().is_some();
            if (granted_op(op) && self.grant().is_some())
                || (lease_op(op) && self.lent().is_some())
                || lease_watch
            {
                Ok(())
            } else {
                Err(e)
            }
        })
    }

    /// For an operation a grant opens: `None` if the roles allow it anyway
    /// (`serve`), else the grant whose scope its arguments must stay in.
    pub(crate) fn scoped(&self, op: Op) -> Option<Arc<GrantScope>> {
        if !granted_op(op) || self.peer.may(op).is_ok() {
            return None;
        }
        if lease_op(op) && self.grant().is_none() && self.lent().is_some() {
            // Within the lease set instead (`crate::lease::check_read`).
            return None;
        }
        Some(self.grant().unwrap_or_default())
    }

    /// Count one operation against `peer-max-ops`.
    pub(crate) fn count_op(&self) -> Result<(), String> {
        let max = self.registry.max_ops;
        if max == 0 {
            return Ok(());
        }
        let mut w = self.state.ops.lock();
        let now = Instant::now();
        if now.saturating_duration_since(w.0) >= Duration::from_secs(60) {
            *w = (now, 0);
        }
        if w.1 >= max {
            return Err(format!(
                "peer {} exceeded its operation quota ({max} per minute)",
                self.peer.short()
            ));
        }
        w.1 += 1;
        Ok(())
    }

    /// Reserve `n` pushed bytes against `peer-pending-quota`.
    // `fetch_update` is deprecated for `try_update` on newer nightlies (the dev
    // shell's); stable 1.98 has no `try_update`.
    #[allow(deprecated)]
    pub(crate) fn reserve(&self, n: u64) -> Result<(), String> {
        let quota = self.registry.pending_quota;
        let r = self
            .state
            .pending
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |p| {
                let next = p.saturating_add(n);
                (quota == 0 || next <= quota).then_some(next)
            });
        match r {
            Ok(_) => {
                // A lease's pushes count against its disk quota too.
                if let Some(l) = self.lent()
                    && let Err(e) = l.try_charge(n)
                {
                    let _ =
                        self.state
                            .pending
                            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |p| {
                                Some(p.saturating_sub(n))
                            });
                    return Err(e);
                }
                self.mine.fetch_add(n, Ordering::SeqCst);
                Ok(())
            }
            Err(p) => Err(format!(
                "peer {} exceeded its pending quota ({quota} bytes; {p} pending, {n} more pushed)",
                self.peer.short()
            )),
        }
    }

    /// Release what this session reserved (its pushes were adopted, or
    /// its lease ended).
    // `fetch_update` is deprecated for `try_update` on newer nightlies (the dev
    // shell's); stable 1.98 has no `try_update`.
    #[allow(deprecated)]
    pub(crate) fn release(&self) {
        let n = self.mine.swap(0, Ordering::SeqCst);
        let _ = self
            .state
            .pending
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |p| {
                Some(p.saturating_sub(n))
            });
    }

    /// The session ended: release its pending bytes after `lease` (when
    /// its temp roots go, [`crate::cas_ops::hold_lease`]).
    pub(crate) fn end(self: Arc<Self>, lease: Duration) {
        if self.mine.load(Ordering::SeqCst) == 0 || lease.is_zero() {
            self.release();
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn(async move {
                    tokio::time::sleep(lease).await;
                    self.release();
                });
            }
            Err(_) => self.release(),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn registry(f: impl FnOnce(&mut PeerSettings)) -> Arc<PeerRegistry> {
        let mut s = PeerSettings::default();
        f(&mut s);
        Arc::new(PeerRegistry::new(&s))
    }

    const NODE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn peer(roles: &[PeerRole]) -> Peer {
        Peer {
            node: NODE.into(),
            roles: roles.iter().copied().collect(),
            lease: None,
        }
    }

    /// Every operation × every role set: allowed, or refused with the
    /// exact message.
    #[test]
    fn authorisation_matrix() {
        use PeerRole::*;
        let sets: [&[PeerRole]; 6] = [
            &[],
            &[Build],
            &[Serve],
            &[Orchestrate],
            &[Build, Serve],
            &[Build, Serve, Orchestrate],
        ];
        let never = |op: Op| {
            format!(
                "peer 0123456789 may not use {}: peers are never trusted users",
                op.name()
            )
        };
        let needs = |op: Op, what: &str| {
            format!(
                "peer 0123456789 may not use {}: it needs {what} here",
                op.name()
            )
        };
        for &op in Op::ALL {
            for roles in sets {
                let p = peer(roles);
                let has = |r| roles.contains(&r);
                let want = match need(op) {
                    Need::Any => Ok(()),
                    Need::Read if has(Build) || has(Serve) => Ok(()),
                    Need::Read => Err(needs(op, "the 'build' or 'serve' role")),
                    Need::Build if has(Build) => Ok(()),
                    Need::Build => Err(needs(op, "the 'build' role")),
                    Need::Serve if has(Serve) => Ok(()),
                    Need::Serve => Err(needs(op, "the 'serve' role")),
                    Need::Orchestrate if has(Orchestrate) => Ok(()),
                    Need::Orchestrate => Err(needs(op, "the 'orchestrate' role")),
                    Need::Never => Err(never(op)),
                };
                assert_eq!(p.may(op), want, "{op:?} with {roles:?}");
            }
        }
        // The table itself, spelt out for the operations that matter most
        // (§8.2): no role grants trusted-user powers.
        for op in [
            Op::CollectGarbage,
            Op::AddPermRoot,
            Op::AddIndirectRoot,
            Op::FindRoots,
            Op::VerifyStore,
            Op::OptimiseStore,
            Op::AddSignatures,
            Op::AddBuildLog,
            Op::QueryActiveBuilds,
        ] {
            assert_eq!(need(op), Need::Never, "{op:?}");
        }
        for (op, n) in [
            (Op::SetOptions, Need::Any),
            (Op::PeerHello, Need::Any),
            (Op::PeerGrant, Need::Any),
            (Op::PeerFetch, Need::Orchestrate),
            (Op::Ping, Need::Any),
            (Op::QueryPathInfo, Need::Read),
            (Op::NarFromPath, Need::Read),
            (Op::CasMissing, Need::Read),
            (Op::BuildDerivation, Need::Build),
            (Op::BuildPathsWithResults, Need::Build),
            (Op::AddMultipleToStore, Need::Build),
            (Op::CasPushPack, Need::Build),
            (Op::CasPushStream, Need::Build),
            (Op::CasAdoptPaths, Need::Build),
            (Op::QueryAllValidPaths, Need::Serve),
            (Op::CasManifests, Need::Serve),
            (Op::CasFetch, Need::Serve),
            (Op::CasFetchStream, Need::Serve),
            (Op::CasDeltas, Need::Serve),
            (Op::CasSync, Need::Serve),
            (Op::CasStage, Need::Build),
            (Op::InventorySince, Need::Serve),
            (Op::InventoryWatch, Need::Serve),
        ] {
            assert_eq!(need(op), n, "{op:?}");
        }
        assert_eq!(
            peer(&[Serve]).may(Op::BuildDerivation).unwrap_err(),
            "peer 0123456789 may not use BuildDerivation: it needs the 'build' role here"
        );
        assert_eq!(
            peer(&[Build]).may(Op::CasFetch).unwrap_err(),
            "peer 0123456789 may not use CasFetch: it needs the 'serve' role here"
        );
        assert_eq!(
            peer(&[Build, Serve, Orchestrate])
                .may(Op::CollectGarbage)
                .unwrap_err(),
            "peer 0123456789 may not use CollectGarbage: peers are never trusted users"
        );
    }

    #[tokio::test]
    async fn sessions_per_node_are_limited() {
        let reg = registry(|s| s.max_streams = 2);
        let a = reg.open(NODE, BTreeSet::new(), None).unwrap();
        let b = reg.open(NODE, BTreeSet::new(), None).unwrap();
        assert!(reg.open(NODE, BTreeSet::new(), None).is_none());
        // Another node has its own sessions.
        assert!(reg.open(&"f".repeat(64), BTreeSet::new(), None).is_some());
        drop(a);
        let c = reg.open(NODE, BTreeSet::new(), None).unwrap();
        drop((b, c));
    }

    #[tokio::test]
    async fn operation_quota() {
        let reg = registry(|s| s.max_ops_per_minute = 3);
        let a = reg.open(NODE, BTreeSet::new(), None).unwrap();
        let b = reg.open(NODE, BTreeSet::new(), None).unwrap();
        a.count_op().unwrap();
        b.count_op().unwrap();
        a.count_op().unwrap();
        // Shared by the node's sessions.
        assert_eq!(
            b.count_op().unwrap_err(),
            "peer 0123456789 exceeded its operation quota (3 per minute)"
        );
        let unlimited = registry(|s| s.max_ops_per_minute = 0);
        let u = unlimited.open(NODE, BTreeSet::new(), None).unwrap();
        for _ in 0..1000 {
            u.count_op().unwrap();
        }
    }

    #[tokio::test]
    async fn pending_quota() {
        let reg = registry(|s| s.pending_quota = 100);
        let a = reg.open(NODE, BTreeSet::new(), None).unwrap();
        let b = reg.open(NODE, BTreeSet::new(), None).unwrap();
        a.reserve(60).unwrap();
        assert_eq!(
            b.reserve(41).unwrap_err(),
            "peer 0123456789 exceeded its pending quota (100 bytes; 60 pending, 41 more pushed)"
        );
        b.reserve(40).unwrap();
        assert_eq!(reg.pending(NODE), 100);
        // Adoption releases the session's own bytes only.
        a.release();
        assert_eq!(reg.pending(NODE), 40);
        b.reserve(60).unwrap();
        // A session without a lease releases at once when it ends.
        b.end(Duration::ZERO);
        assert_eq!(reg.pending(NODE), 0);
    }

    #[tokio::test]
    async fn pending_bytes_outlive_the_session_for_the_lease() {
        let reg = registry(|s| s.pending_quota = 100);
        let a = reg.open(NODE, BTreeSet::new(), None).unwrap();
        a.reserve(100).unwrap();
        a.end(Duration::from_millis(300));
        let b = reg.open(NODE, BTreeSet::new(), None).unwrap();
        assert!(b.reserve(1).is_err());
        tokio::time::sleep(Duration::from_millis(600)).await;
        b.reserve(100).unwrap();
    }
}
