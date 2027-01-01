//! Dial-in builders in the daemon (`docs/m8-dialin-design.md`, Decision
//! 42 (k)): builders that dial a central orchestrator over iroh and hold
//! the connection; the orchestrator builds on them as on `ekabuild://`
//! machines.
//!
//! **Orchestrator** (`dialin = true`, `peer-listen` set):
//!
//! - **Tokens** (§3): `ekabuild dialin token issue` stores a token
//!   (BLAKE3 of the secret, never the secret; `ekabuild-store::dialin`)
//!   and prints an `ekadialin1` token signed with the node key. Tokens are
//!   multi-use, up to `max-builders`; expiry refuses new joins, revocation
//!   also kicks the builders that joined with it.
//! - **Join** (`DialinJoin`, from a node admitted to present a token):
//!   the secret is compared in constant time; the node becomes a
//!   [`Member`] and executor `dialin:<node>` (`RemoteBuilders::add_dynamic`)
//!   whose connector opens streams on the connection the builder dialled
//!   and never dials ([`IrohConnector::inbound`]). Its class and keys are
//!   the token's (Decision 33). A node that joins again replaces its
//!   membership.
//! - **Heartbeat** (§4): `Ping` on a fresh stream of that connection every
//!   `dialin-heartbeat`; after `dialin-heartbeat-misses` failures in a row,
//!   or when the connection closes, the member is removed: its executor
//!   is retired, its running builds are lost and re-placed (M5 §6).
//! - **Drain**: a draining member takes no new builds; `DialinJoin`
//!   `drain` answers with its running builds, `leave` removes it.
//!
//! **Builder** (`dialin-token-file`, or `ekabuild dialin join`): a loop
//! dials the token's orchestrator, serves the streams it opens on that
//! connection as peer sessions (the orchestrator holds `build` and `serve`
//! here, never a trusted user), joins, and rejoins with backoff when the
//! connection drops, until a refusal that cannot change (bad, expired or
//! revoked token). [`leave`] drains (until the orchestrator runs nothing
//! here, or `dialin-drain-timeout`) and leaves; the daemon does it on
//! SIGTERM.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use ekabuild_config::machines::MachineTrust;
use ekabuild_peer::dialin::{
    self as dlib, AdminRequest, JoinReply, JoinRequest, JoinStatus, JoinToken, TokenId,
};
use ekabuild_peer::iroh::{ALPN, CLOSE_REFUSED, IrohConnector, PeerTarget, serve_connection};
use ekabuild_peer::lease::unix_now;
use ekabuild_sched::executor::JobShape;
use ekabuild_store::dialin::TokenRow;
use ekabuild_wire::daemon::OpError;
use ekabuild_wire::worker::Op;
use iroh::endpoint::{Connection, VarInt};
use parking_lot::{Mutex, RwLock};
use serde_json::json;

use crate::cas_ops::Caller;
use crate::peer_auth::PeerSession;
use crate::remote::DynamicKind;
use crate::state::{Daemon, op_err};

/// Revoked and expired tokens are listed (and kept) this long.
const KEEP_ENDED: u64 = 7 * 24 * 3600;

/// How long a builder waits to dial its orchestrator.
const DIAL_TIMEOUT: Duration = Duration::from_secs(20);

/// The builder's reconnect backoff: from 1 s, doubling, at most this.
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// The file `ekabuild dialin join` keeps the token in, under the ekabuild
/// state dir.
const STATE_TOKEN: &str = "dialin/token";

fn short(node: &str) -> &str {
    &node[..node.len().min(10)]
}

// ---------------------------------------------------------------------
// Orchestrator

/// One issued token.
#[derive(Debug)]
struct Token {
    id: String,
    secret_hash: [u8; 32],
    name: String,
    created: u64,
    expiry: u64,
    /// Unix seconds; 0: not revoked.
    revoked: AtomicU64,
    max_builders: u32,
    trust: MachineTrust,
    keys: Vec<String>,
    joins: AtomicU64,
}

impl Token {
    fn row(&self) -> TokenRow {
        TokenRow {
            id: self.id.clone(),
            secret_hash: self.secret_hash,
            name: self.name.clone(),
            created: self.created,
            expiry: self.expiry,
            revoked: self.revoked.load(Ordering::SeqCst),
            max_builders: self.max_builders,
            trust: self.trust.as_str().to_owned(),
            keys: serde_json::to_string(&self.keys).unwrap_or_else(|_| "[]".into()),
            joins: self.joins.load(Ordering::SeqCst),
        }
    }

    fn from_row(r: TokenRow) -> Self {
        Self {
            id: r.id,
            secret_hash: r.secret_hash,
            name: r.name,
            created: r.created,
            expiry: r.expiry,
            revoked: AtomicU64::new(r.revoked),
            max_builders: r.max_builders,
            trust: MachineTrust::parse(&r.trust).unwrap_or_default(),
            keys: serde_json::from_str(&r.keys).unwrap_or_default(),
            joins: AtomicU64::new(r.joins),
        }
    }

    fn state(&self, now: u64) -> &'static str {
        if self.revoked.load(Ordering::SeqCst) > 0 {
            "revoked"
        } else if now >= self.expiry {
            "expired"
        } else {
            "active"
        }
    }
}

/// A builder that joined (orchestrator side).
#[derive(Debug)]
pub(crate) struct Member {
    node: String,
    token: String,
    conn: Connection,
    joined: u64,
    systems: Vec<String>,
    jobs: u32,
    speed: f32,
    draining: AtomicBool,
    /// A drain's copy home of the outputs only this member holds runs.
    evacuating: AtomicBool,
    misses: AtomicU32,
    /// Set when removed (by whoever removed it first).
    gone: AtomicBool,
}

impl Member {
    fn state(&self) -> &'static str {
        if self.draining.load(Ordering::SeqCst) {
            "draining"
        } else {
            "active"
        }
    }

    fn status(&self) -> serde_json::Value {
        json!({
            "token": self.token,
            "state": self.state(),
            "joinedAt": self.joined,
            "missedPings": self.misses.load(Ordering::SeqCst),
        })
    }
}

// ---------------------------------------------------------------------
// Builder

/// The builder's membership, as `ekabuild dialin status` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Connecting(String),
    Active,
    Draining,
    Left,
    Refused(String),
}

impl Phase {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Connecting(_) => "connecting",
            Self::Active => "active",
            Self::Draining => "draining",
            Self::Left => "left",
            Self::Refused(_) => "refused",
        }
    }

    fn settled(&self) -> bool {
        !matches!(self, Self::Connecting(_))
    }
}

/// Where the builder's token came from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    /// `dialin-token-file`.
    Setting,
    /// `ekabuild dialin join` (kept in [`STATE_TOKEN`]).
    Joined,
}

/// The builder's side: the orchestrator it joins.
#[derive(Debug)]
pub(crate) struct Joining {
    token: JoinToken,
    source: Source,
    phase: tokio::sync::watch::Sender<Phase>,
    conn: Mutex<Option<Connection>>,
    executor: Mutex<String>,
    /// Stop rejoining (leaving or replaced).
    stop: AtomicBool,
    stopped: tokio::sync::Notify,
}

impl Joining {
    fn new(token: JoinToken, source: Source) -> Arc<Self> {
        Arc::new(Self {
            token,
            source,
            phase: tokio::sync::watch::channel(Phase::Connecting(String::new())).0,
            conn: Mutex::new(None),
            executor: Mutex::new(String::new()),
            stop: AtomicBool::new(false),
            stopped: tokio::sync::Notify::new(),
        })
    }

    fn set_phase(&self, p: Phase) {
        self.phase.send_replace(p);
    }

    fn halt(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.stopped.notify_waiters();
    }
}

/// The daemon's dial-in state, both sides (in [`crate::mesh::Mesh`]).
#[derive(Debug, Default)]
pub(crate) struct DialinBook {
    tokens: Mutex<BTreeMap<String, Arc<Token>>>,
    members: Mutex<BTreeMap<String, Arc<Member>>>,
    joining: Mutex<Option<Arc<Joining>>>,
    /// The node id of the orchestrator this builder joins (its sessions
    /// here hold `build` and `serve`).
    orchestrator: RwLock<Option<String>>,
}

impl DialinBook {
    /// Whether `node` is a joined builder here.
    pub(crate) fn is_member(&self, node: &str) -> bool {
        self.members.lock().contains_key(node)
    }

    /// Whether `node` is the orchestrator this builder joins.
    pub(crate) fn is_orchestrator(&self, node: &str) -> bool {
        self.orchestrator.read().as_deref() == Some(node)
    }

    /// Whether this builder joins (or rejoins) an orchestrator now.
    pub(crate) fn joined(&self) -> bool {
        self.joining
            .lock()
            .as_ref()
            .is_some_and(|j| !j.stop.load(Ordering::SeqCst))
    }

    fn token(&self, id: &str) -> Option<Arc<Token>> {
        self.tokens.lock().get(id).cloned()
    }

    fn joining(&self) -> Option<Arc<Joining>> {
        self.joining.lock().clone()
    }
}

/// Load the tokens (orchestrator) and join the configured orchestrator
/// (builder). Called once the peer endpoint (if any) is up.
pub(crate) fn start(daemon: &Arc<Daemon>) {
    let book = &daemon.mesh.dialin;
    let s = &daemon.settings.dialin;
    if s.enable && daemon.settings.peer.listen.is_empty() {
        eprintln!("warning: 'dialin = true' needs 'peer-listen'; no builder can dial in");
    }
    let _ = daemon
        .store
        .dialin_prune_tokens(unix_now().saturating_sub(KEEP_ENDED));
    match daemon.store.dialin_tokens() {
        Ok(rows) => {
            let mut t = book.tokens.lock();
            for r in rows {
                t.insert(r.id.clone(), Arc::new(Token::from_row(r)));
            }
        }
        Err(e) => eprintln!("warning: cannot read the dial-in tokens: {e}"),
    }
    // The builder side: the setting first, else a token `join` kept.
    let (text, source) = if !s.token_file.is_empty() {
        match std::fs::read_to_string(&s.token_file) {
            Ok(t) => (Some(t), Source::Setting),
            Err(e) => {
                eprintln!(
                    "warning: dialin-token-file '{}': {e}; not joining",
                    s.token_file
                );
                (None, Source::Setting)
            }
        }
    } else {
        (
            std::fs::read_to_string(daemon.paths.ekabuild_state_dir.join(STATE_TOKEN)).ok(),
            Source::Joined,
        )
    };
    if let Some(text) = text {
        match JoinToken::decode(&text) {
            Ok(t) => {
                let j = Joining::new(t, source);
                *book.joining.lock() = Some(Arc::clone(&j));
                tokio::spawn(run_builder(Arc::downgrade(daemon), j));
            }
            Err(e) => eprintln!("warning: the dial-in token: {e}; not joining"),
        }
    }
}

fn persist(d: &Arc<Daemon>, t: &Arc<Token>) {
    let (d, row) = (Arc::clone(d), t.row());
    let f = move || {
        if let Err(e) = d.store.dialin_put_token(row) {
            tracing::warn!("persisting a dial-in token: {e}");
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(h) => {
            h.spawn_blocking(f);
        }
        Err(_) => f(),
    }
}

/// `DialinJoin` from `peer`'s node (orchestrator side).
pub(crate) async fn join(
    d: &Arc<Daemon>,
    peer: Option<&Arc<PeerSession>>,
    body: &[u8],
) -> Result<Vec<u8>, OpError> {
    let p = peer.ok_or_else(|| OpError::new("DialinJoin is for peer sessions"))?;
    let node = p.peer.node.clone();
    let req: JoinRequest =
        serde_json::from_slice(body).map_err(|e| op_err(format!("invalid DialinJoin: {e}")))?;
    let reply = if !d.settings.dialin.enable {
        JoinReply::refused(JoinStatus::Disabled)
    } else {
        match req {
            JoinRequest::Join {
                token,
                secret,
                systems,
                supported_features,
                mandatory_features,
                max_jobs,
                speed_factor,
            } => {
                let announced = Announced {
                    systems,
                    supported_features,
                    mandatory_features,
                    max_jobs,
                    speed_factor,
                };
                admit(d, p, &node, &token, &secret, announced)
            }
            JoinRequest::Drain => match member(d, &node) {
                Some(m) => {
                    if !m.draining.swap(true, Ordering::SeqCst) {
                        tracing::info!("dial-in builder {} is draining", short(&node));
                    }
                    let held = evacuate(d, &m).await;
                    member_reply(d, &m, held)
                }
                None => JoinReply::refused(JoinStatus::NotMember),
            },
            JoinRequest::Leave => {
                if remove_member(d, &node, None, "left") {
                    JoinReply {
                        state: "left".into(),
                        ..JoinReply::refused(JoinStatus::Ok)
                    }
                } else {
                    JoinReply::refused(JoinStatus::NotMember)
                }
            }
        }
    };
    serde_json::to_vec(&reply).map_err(op_err)
}

/// The member of `node` (the lock released).
fn member(d: &Daemon, node: &str) -> Option<Arc<Member>> {
    d.mesh.dialin.members.lock().get(node).cloned()
}

/// A draining member: the outputs only it holds (remote-only, not at
/// home), which would be lost when it leaves, so consumers would have to
/// rebuild them. Their copy home starts (once at a time); the builder
/// waits while the count is not 0 (concern 462). A path it cannot deliver
/// or home rejects stops counting (`Scheduler::evacuate`).
async fn evacuate(d: &Arc<Daemon>, m: &Arc<Member>) -> u64 {
    let b = d.builds();
    let Some(id) = b.remotes.dynamic_executor(DynamicKind::Dialin, &m.node) else {
        return 0;
    };
    let held = match b.scheduler.sole_held(&id).await {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!("dial-in builder {}: outputs it holds: {e}", short(&m.node));
            return 0;
        }
    };
    if !held.is_empty() && !m.evacuating.swap(true, Ordering::SeqCst) {
        tracing::info!(
            "dial-in builder {} is draining: copying home {} output(s) only it holds",
            short(&m.node),
            held.len()
        );
        let (sched, m) = (b.scheduler.clone(), Arc::clone(m));
        tokio::spawn(async move {
            if let Err(e) = sched.evacuate(&id).await {
                tracing::warn!(
                    "dial-in builder {}: copying its outputs home: {e}",
                    short(&m.node)
                );
            }
            m.evacuating.store(false, Ordering::SeqCst);
        });
    }
    held.len() as u64
}

/// What a joining builder offers.
struct Announced {
    systems: Vec<String>,
    supported_features: Vec<String>,
    mandatory_features: Vec<String>,
    max_jobs: u32,
    speed_factor: f32,
}

fn member_reply(d: &Arc<Daemon>, m: &Member, held: u64) -> JoinReply {
    JoinReply {
        status: JoinStatus::Ok,
        state: m.state().into(),
        running: d
            .builds()
            .remotes
            .dynamic_running(DynamicKind::Dialin, &m.node)
            .unwrap_or(0),
        held,
        heartbeat: d.settings.dialin.heartbeat,
        executor: DynamicKind::Dialin.key(&m.node),
    }
}

/// Check a join and register the member.
fn admit(
    d: &Arc<Daemon>,
    p: &Arc<PeerSession>,
    node: &str,
    token: &str,
    secret: &str,
    a: Announced,
) -> JoinReply {
    let book = &d.mesh.dialin;
    let Some(t) = book.token(token.trim()) else {
        tracing::warn!("refused a dial-in join by {}: unknown token", short(node));
        return JoinReply::refused(JoinStatus::BadToken);
    };
    let secret = BASE64URL_NOPAD
        .decode(secret.as_bytes())
        .unwrap_or_default();
    // Constant time (`blake3::Hash`'s `PartialEq`).
    let good = blake3::hash(&secret) == blake3::Hash::from_bytes(t.secret_hash);
    let now = unix_now();
    let status = if !good {
        JoinStatus::BadToken
    } else if t.revoked.load(Ordering::SeqCst) > 0 {
        JoinStatus::Revoked
    } else if now >= t.expiry {
        JoinStatus::Expired
    } else if t.max_builders > 0
        && book
            .members
            .lock()
            .values()
            .filter(|m| m.token == t.id && m.node != node)
            .count()
            >= t.max_builders as usize
    {
        JoinStatus::Full
    } else {
        JoinStatus::Ok
    };
    if status != JoinStatus::Ok {
        tracing::warn!(
            "refused a dial-in join by {} with token {}: {status:?}",
            short(node),
            t.id
        );
        return JoinReply::refused(status);
    }
    let (Some(conn), Some(ep)) = (p.conn().cloned(), d.mesh.endpoint()) else {
        return JoinReply::refused(JoinStatus::Disabled);
    };
    if a.systems.is_empty() {
        tracing::warn!("refused a dial-in join by {}: no systems", short(node));
        return JoinReply::refused(JoinStatus::BadToken);
    }
    let m = Arc::new(Member {
        node: node.to_owned(),
        token: t.id.clone(),
        conn: conn.clone(),
        joined: now,
        systems: a.systems.clone(),
        jobs: a.max_jobs.max(1),
        speed: if a.speed_factor.is_finite() && a.speed_factor > 0.0 {
            a.speed_factor
        } else {
            1.0
        },
        draining: AtomicBool::new(false),
        evacuating: AtomicBool::new(false),
        misses: AtomicU32::new(0),
        gone: AtomicBool::new(false),
    });
    // A rejoin replaces the previous membership (and its connection).
    if let Some(old) = book.members.lock().remove(node) {
        old.gone.store(true, Ordering::SeqCst);
        if old.conn.stable_id() != conn.stable_id() {
            old.conn
                .close(VarInt::from_u32(0), b"replaced by a new connection");
        }
    }
    let gate_m = Arc::downgrade(&m);
    let status_m = Arc::downgrade(&m);
    let added = d.builds().remotes.add_dynamic(
        crate::remote::DynamicMachine {
            kind: DynamicKind::Dialin,
            id: node.to_owned(),
            target: PeerTarget {
                node: conn.remote_id(),
                addrs: Vec::new(),
                relay: None,
            },
            connector: IrohConnector::inbound(ep, conn),
            systems: a.systems.into_iter().collect(),
            features: a.supported_features.into_iter().collect(),
            mandatory_features: a.mandatory_features.into_iter().collect(),
            jobs: m.jobs,
            speed: m.speed,
            trust: t.trust,
            keys: t.keys.clone(),
            transfer_connections: None,
            gate: Arc::new(move |_: &JobShape| {
                gate_m
                    .upgrade()
                    .is_some_and(|m| !m.draining.load(Ordering::SeqCst))
            }),
            direct_fetch: false,
            extra: Some(Arc::new(move || {
                status_m
                    .upgrade()
                    .map_or(serde_json::Value::Null, |m| m.status())
            })),
        },
        true,
    );
    if let Err(e) = added {
        tracing::warn!("cannot add dial-in builder {}: {e}", short(node));
        return JoinReply::refused(JoinStatus::Disabled);
    }
    book.members.lock().insert(node.to_owned(), Arc::clone(&m));
    t.joins.fetch_add(1, Ordering::SeqCst);
    persist(d, &t);
    tracing::info!(
        "dial-in builder {} joined with token {} as executor {} ({}, {} jobs, {:?})",
        short(node),
        t.id,
        DynamicKind::Dialin.key(node),
        m.systems.join(" "),
        m.jobs,
        t.trust
    );
    tokio::spawn(monitor(Arc::downgrade(d), Arc::clone(&m)));
    member_reply(d, &m, 0)
}

/// Remove `node`'s membership (`only`: if it is still that one), retire
/// its executor and close its connection. Returns whether it was there.
fn remove_member(d: &Arc<Daemon>, node: &str, only: Option<&Arc<Member>>, why: &str) -> bool {
    let m = {
        let mut ms = d.mesh.dialin.members.lock();
        match ms.get(node) {
            Some(m) if only.is_none_or(|o| Arc::ptr_eq(o, m)) => ms.remove(node),
            _ => None,
        }
    };
    let Some(m) = m else {
        return false;
    };
    m.gone.store(true, Ordering::SeqCst);
    d.builds().remotes.remove_dynamic(DynamicKind::Dialin, node);
    // A builder that left closes its connection after the answer.
    if why != "left" {
        m.conn
            .close(VarInt::from_u32(CLOSE_REFUSED), why.as_bytes());
    }
    tracing::info!("dial-in builder {} removed: {why}", short(node));
    true
}

/// Ping a member until it goes: removed when its connection closes or it
/// misses `dialin-heartbeat-misses` pings in a row.
async fn monitor(weak: Weak<Daemon>, m: Arc<Member>) {
    let (every, misses) = match weak.upgrade() {
        Some(d) => (
            Duration::from_secs(d.settings.dialin.heartbeat.max(1)),
            d.settings.dialin.heartbeat_misses.max(1),
        ),
        None => return,
    };
    loop {
        tokio::select! {
            _ = m.conn.closed() => {
                if let Some(d) = weak.upgrade() {
                    remove_member(&d, &m.node, Some(&m), "disconnected");
                }
                return;
            }
            () = tokio::time::sleep(every) => {}
        }
        if m.gone.load(Ordering::SeqCst) {
            return;
        }
        let ok = matches!(
            tokio::time::timeout(every, dlib::call(&m.conn, Op::Ping, &[])).await,
            Ok(Ok(_))
        );
        if ok {
            m.misses.store(0, Ordering::SeqCst);
            continue;
        }
        let n = m.misses.fetch_add(1, Ordering::SeqCst) + 1;
        tracing::debug!("dial-in builder {} missed a ping ({n})", short(&m.node));
        if n >= misses {
            if let Some(d) = weak.upgrade() {
                remove_member(&d, &m.node, Some(&m), "missed heartbeats");
            }
            return;
        }
    }
}

/// `ekabuild dialin token issue`.
async fn issue(d: &Arc<Daemon>, req: AdminRequest) -> Result<serde_json::Value, String> {
    let AdminRequest::IssueToken {
        duration,
        name,
        max_builders,
        trust,
        keys,
        addrs,
    } = req
    else {
        return Err("internal error: not an issue request".into());
    };
    if !d.settings.dialin.enable {
        return Err("this daemon does not accept dial-in builders: set 'dialin = true'".into());
    }
    let ep = d.mesh.endpoint().ok_or_else(|| {
        "this daemon does not listen for peers: set 'peer-listen' for dial-in builders".to_owned()
    })?;
    if duration == 0 {
        return Err("a token must last longer than zero".into());
    }
    let trust = match trust.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        None => MachineTrust::Trusted,
        Some(t) => MachineTrust::parse(t).ok_or_else(|| {
            format!(
                "unknown trust class '{t}' (want trusted, trusted-unsigned, verified or untrusted)"
            )
        })?,
    };
    let (_, errors) = crate::keys::PublicKeys::parse_strict(&keys);
    if let Some(e) = errors.into_iter().next() {
        return Err(format!("--key: {e}"));
    }
    let addrs = crate::lease::ticket_addrs(&ep, &addrs)?;
    let key = d.mesh.node_key()?;
    let secret = iroh::SecretKey::generate().to_bytes();
    let id = TokenId::generate();
    let now = unix_now();
    let token = JoinToken {
        id,
        node: key.public(),
        secret,
        expiry: now.saturating_add(duration),
        addrs,
        relays: ep.addr().relay_urls().map(ToString::to_string).collect(),
    };
    let text = token.encode(&key)?;
    let t = Arc::new(Token {
        id: id.to_string(),
        secret_hash: *blake3::hash(&secret).as_bytes(),
        name,
        created: now,
        expiry: token.expiry,
        revoked: AtomicU64::new(0),
        max_builders,
        trust,
        keys,
        joins: AtomicU64::new(0),
    });
    let (d2, row) = (Arc::clone(d), t.row());
    tokio::task::spawn_blocking(move || d2.store.dialin_put_token(row))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    d.mesh
        .dialin
        .tokens
        .lock()
        .insert(t.id.clone(), Arc::clone(&t));
    tracing::info!(
        "issued dial-in token {} until {} ({:?})",
        t.id,
        t.expiry,
        t.trust
    );
    Ok(json!({ "id": t.id, "token": text, "expiry": t.expiry }))
}

/// `ekabuild dialin token revoke`: refuse the token, kick its builders.
async fn revoke(d: &Arc<Daemon>, id: &str) -> Result<serde_json::Value, String> {
    let id = id.trim();
    let t = d
        .mesh
        .dialin
        .token(id)
        .ok_or_else(|| format!("no dial-in token '{id}'"))?;
    if t.revoked.load(Ordering::SeqCst) == 0 {
        t.revoked.store(unix_now().max(1), Ordering::SeqCst);
    }
    let (d2, row) = (Arc::clone(d), t.row());
    tokio::task::spawn_blocking(move || d2.store.dialin_put_token(row))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let kicked: Vec<String> = d
        .mesh
        .dialin
        .members
        .lock()
        .values()
        .filter(|m| m.token == t.id)
        .map(|m| m.node.clone())
        .collect();
    for n in &kicked {
        remove_member(d, n, None, "token revoked");
    }
    tracing::info!(
        "revoked dial-in token {} ({} builder(s) kicked)",
        t.id,
        kicked.len()
    );
    Ok(json!({ "id": t.id, "state": "revoked", "kicked": kicked }))
}

/// The orchestrator's tokens and members.
fn orchestrator_status(d: &Arc<Daemon>) -> serde_json::Value {
    let now = unix_now();
    let members: Vec<Arc<Member>> = d.mesh.dialin.members.lock().values().cloned().collect();
    let tokens: Vec<serde_json::Value> = d
        .mesh
        .dialin
        .tokens
        .lock()
        .values()
        .map(|t| {
            json!({
                "id": t.id,
                "name": t.name,
                "state": t.state(now),
                "created": t.created,
                "expiry": t.expiry,
                "remaining": t.expiry.saturating_sub(now),
                "maxBuilders": t.max_builders,
                "trust": t.trust.as_str(),
                "keys": t.keys,
                "joins": t.joins.load(Ordering::SeqCst),
                "members": members.iter().filter(|m| m.token == t.id).count(),
            })
        })
        .collect();
    let members: Vec<serde_json::Value> = members
        .iter()
        .map(|m| {
            json!({
                "node": m.node,
                "executor": DynamicKind::Dialin.key(&m.node),
                "token": m.token,
                "state": m.state(),
                "joinedAt": m.joined,
                "systems": m.systems,
                "maxJobs": m.jobs,
                "speedFactor": m.speed,
                "running": d
                    .builds()
                    .remotes
                    .dynamic_running(DynamicKind::Dialin, &m.node)
                    .unwrap_or(0),
                "missedPings": m.misses.load(Ordering::SeqCst),
            })
        })
        .collect();
    json!({
        "enabled": d.settings.dialin.enable,
        "tokens": tokens,
        "members": members,
    })
}

// ---------------------------------------------------------------------
// Builder

/// What this builder announces.
fn announce(d: &Arc<Daemon>, t: &JoinToken) -> JoinRequest {
    let info = crate::peer_ops::node_info(d, Vec::new());
    let s = &d.settings.dialin;
    JoinRequest::Join {
        token: t.id.to_string(),
        secret: BASE64URL_NOPAD.encode(&t.secret),
        systems: info.systems,
        supported_features: info.features,
        mandatory_features: info.mandatory_features,
        max_jobs: if s.max_jobs > 0 {
            s.max_jobs
        } else {
            d.settings.max_jobs.max(1)
        },
        speed_factor: s.speed_factor(),
    }
}

/// Why a join attempt failed.
enum JoinError {
    Refused(JoinStatus),
    Other(String),
}

/// Dial the orchestrator, serve its streams, and join.
async fn connect_and_join(d: &Arc<Daemon>, j: &Joining) -> Result<Connection, JoinError> {
    let ep = d
        .mesh
        .connector()
        .endpoint()
        .await
        .map_err(|e| JoinError::Other(e.to_string()))?;
    let conn = tokio::time::timeout(DIAL_TIMEOUT, ep.connect(j.token.endpoint_addr(), ALPN))
        .await
        .map_err(|_| JoinError::Other("the orchestrator did not answer in time".into()))?
        .map_err(|e| JoinError::Other(format!("cannot connect to the orchestrator: {e}")))?;
    *d.mesh.dialin.orchestrator.write() = Some(j.token.node.to_string());
    tokio::spawn(serve_connection(
        conn.clone(),
        j.token.node,
        crate::mesh::handler(d),
    ));
    let reply = match dlib::join(&conn, &announce(d, &j.token)).await {
        Ok(r) => r,
        Err(e) => {
            conn.close(VarInt::from_u32(0), b"join failed");
            return Err(JoinError::Other(e));
        }
    };
    if reply.status != JoinStatus::Ok {
        conn.close(VarInt::from_u32(0), b"join refused");
        return Err(JoinError::Refused(reply.status));
    }
    *j.executor.lock() = reply.executor;
    Ok(conn)
}

/// Join and stay joined until stopped or refused for good.
async fn run_builder(weak: Weak<Daemon>, j: Arc<Joining>) {
    let mut backoff = Duration::from_secs(1);
    let orchestrator = j.token.node.fmt_short().to_string();
    loop {
        if j.stop.load(Ordering::SeqCst) {
            return;
        }
        let Some(d) = weak.upgrade() else {
            return;
        };
        match connect_and_join(&d, &j).await {
            Ok(conn) => {
                backoff = Duration::from_secs(1);
                *j.conn.lock() = Some(conn.clone());
                j.set_phase(Phase::Active);
                eprintln!(
                    "ekabuildd: joined orchestrator {orchestrator} as a dial-in builder ({})",
                    j.executor.lock()
                );
                drop(d);
                tokio::select! {
                    _ = conn.closed() => {}
                    () = j.stopped.notified() => {}
                }
                *j.conn.lock() = None;
                if j.stop.load(Ordering::SeqCst) {
                    return;
                }
                eprintln!(
                    "ekabuildd: lost the connection to orchestrator {orchestrator} ({}); rejoining",
                    conn.close_reason()
                        .map_or_else(|| "closed".to_owned(), |r| r.to_string())
                );
                j.set_phase(Phase::Connecting("connection lost".into()));
            }
            Err(JoinError::Refused(s)) if s.permanent() => {
                eprintln!(
                    "ekabuildd: orchestrator {orchestrator} refused to join: {}",
                    s.message()
                );
                j.set_phase(Phase::Refused(s.message().to_owned()));
                return;
            }
            Err(JoinError::Refused(s)) => {
                tracing::warn!("joining orchestrator {orchestrator}: {}", s.message());
                j.set_phase(Phase::Connecting(s.message().to_owned()));
            }
            Err(JoinError::Other(e)) => {
                tracing::warn!("joining orchestrator {orchestrator}: {e}");
                j.set_phase(Phase::Connecting(e));
            }
        }
        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            () = j.stopped.notified() => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Drain and leave the orchestrator this builder joined: no new builds,
/// wait (up to `dialin-drain-timeout`, `0`: no limit) until the
/// orchestrator runs nothing here, then leave and stop rejoining. Returns
/// a note when the wait was cut short. Nothing to do when not joined.
pub(crate) async fn leave(d: &Arc<Daemon>) -> Option<String> {
    let j = d.mesh.dialin.joining()?;
    j.stop.store(true, Ordering::SeqCst);
    let conn = j.conn.lock().clone();
    let mut note = None;
    if let Some(conn) = conn {
        j.set_phase(Phase::Draining);
        let limit = d.settings.dialin.drain_timeout;
        let t0 = tokio::time::Instant::now();
        let mut said = false;
        loop {
            match dlib::join(&conn, &JoinRequest::Drain).await {
                Ok(r) if r.status == JoinStatus::Ok && (r.running > 0 || r.held > 0) => {
                    if !said {
                        eprintln!(
                            "ekabuildd: draining: waiting for {} build(s) of the orchestrator \
                             and the copy of {} output(s) only this builder holds",
                            r.running, r.held
                        );
                        said = true;
                    }
                }
                Ok(_) => break,
                Err(e) => {
                    note = Some(format!("the orchestrator went away while draining: {e}"));
                    break;
                }
            }
            if limit > 0 && t0.elapsed() >= Duration::from_secs(limit) {
                note = Some(format!(
                    "dialin-drain-timeout ({limit} s) passed with builds running; leaving"
                ));
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let _ = dlib::join(&conn, &JoinRequest::Leave).await;
        conn.close(VarInt::from_u32(0), b"left");
    }
    j.halt();
    j.set_phase(Phase::Left);
    *d.mesh.dialin.orchestrator.write() = None;
    if let Some(n) = &note {
        eprintln!("warning: {n}");
    }
    eprintln!("ekabuildd: left the orchestrator");
    note
}

/// `ekabuild dialin join`: keep the token and join now.
async fn join_now(d: &Arc<Daemon>, text: &str) -> Result<serde_json::Value, String> {
    if !d.settings.dialin.token_file.is_empty() {
        return Err("this daemon joins with 'dialin-token-file'; change that instead".into());
    }
    let token = JoinToken::decode(text)?;
    if token.expiry <= unix_now() {
        return Err("this join token has expired".into());
    }
    if let Some(j) = d.mesh.dialin.joining()
        && !j.stop.load(Ordering::SeqCst)
    {
        if j.token.node != token.node || j.token.id != token.id {
            return Err(format!(
                "this daemon already joins orchestrator {}; run 'ekabuild dialin leave' first",
                j.token.node.fmt_short()
            ));
        }
        return Ok(builder_status(d));
    }
    let file = d.paths.ekabuild_state_dir.join(STATE_TOKEN);
    let text = text.trim().to_owned();
    tokio::task::spawn_blocking(move || write_private(&file, &text))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("keeping the token: {e}"))?;
    let j = Joining::new(token, Source::Joined);
    let mut rx = j.phase.subscribe();
    *d.mesh.dialin.joining.lock() = Some(Arc::clone(&j));
    tokio::spawn(run_builder(Arc::downgrade(d), Arc::clone(&j)));
    // The first answer (or a timeout): what the user sees.
    let _ = tokio::time::timeout(
        DIAL_TIMEOUT + dlib::CALL_TIMEOUT,
        rx.wait_for(Phase::settled),
    )
    .await;
    let phase = j.phase.borrow().clone();
    if let Phase::Refused(why) = phase {
        let _ = std::fs::remove_file(d.paths.ekabuild_state_dir.join(STATE_TOKEN));
        return Err(why);
    }
    Ok(builder_status(d))
}

fn write_private(file: &std::path::Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = file.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, file)
}

/// `ekabuild dialin leave`.
async fn leave_now(d: &Arc<Daemon>, wait: bool) -> Result<serde_json::Value, String> {
    let j = d
        .mesh
        .dialin
        .joining()
        .ok_or_else(|| "this daemon has not joined an orchestrator".to_owned())?;
    if j.source == Source::Joined {
        let _ = std::fs::remove_file(d.paths.ekabuild_state_dir.join(STATE_TOKEN));
    }
    if wait {
        let note = leave(d).await;
        let mut v = builder_status(d);
        v["note"] = json!(note);
        Ok(v)
    } else {
        let d2 = Arc::clone(d);
        tokio::spawn(async move {
            leave(&d2).await;
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        Ok(builder_status(d))
    }
}

/// This builder's membership.
fn builder_status(d: &Arc<Daemon>) -> serde_json::Value {
    let Some(j) = d.mesh.dialin.joining() else {
        return serde_json::Value::Null;
    };
    let phase = j.phase.borrow().clone();
    let why = match &phase {
        Phase::Connecting(w) | Phase::Refused(w) if !w.is_empty() => Some(w.clone()),
        _ => None,
    };
    json!({
        "orchestrator": j.token.node.to_string(),
        "token": j.token.id.to_string(),
        "expiry": j.token.expiry,
        "state": phase.as_str(),
        "reason": why,
        "executor": j.executor.lock().clone(),
        "source": match j.source {
            Source::Setting => "dialin-token-file",
            Source::Joined => "ekabuild dialin join",
        },
    })
}

/// `DialinAdmin`: trusted socket clients only.
pub(crate) async fn admin(
    d: &Arc<Daemon>,
    caller: Caller<'_>,
    body: &[u8],
) -> Result<Vec<u8>, OpError> {
    if caller.peer.is_some() || !caller.trusted {
        return Err(OpError::new(
            "ekabuild dialin needs a trusted user of this daemon",
        ));
    }
    let req: AdminRequest =
        serde_json::from_slice(body).map_err(|e| op_err(format!("invalid DialinAdmin: {e}")))?;
    let out = match req {
        r @ AdminRequest::IssueToken { .. } => issue(d, r).await,
        AdminRequest::ListTokens => Ok(orchestrator_status(d)),
        AdminRequest::RevokeToken { id } => revoke(d, &id).await,
        AdminRequest::Join { token } => join_now(d, &token).await,
        AdminRequest::Leave { wait } => leave_now(d, wait).await,
        AdminRequest::Status => Ok(json!({
            "orchestrator": orchestrator_status(d),
            "builder": builder_status(d),
        })),
    }
    .map_err(OpError::new)?;
    serde_json::to_vec(&out).map_err(op_err)
}
