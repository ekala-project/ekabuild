//! Connections and connection pools (`docs/m5-design.md` §2.2).
//!
//! A machine has three pools: one *control* connection (probes and
//! metadata), up to `maxJobs` *job* connections (`BuildDerivation` blocks
//! its connection) and `remote-transfer-connections` *transfer*
//! connections; pins have their own connection ([`super::pin`]).
//! Connections are opened lazily, dropped after `remote-idle-timeout`, and
//! health-checked with `QueryValidPaths([])` before reuse after a pause.
//!
//! A connection goes back to its pool only through [`Pooled::release`],
//! after an operation completed: a connection dropped mid-operation (a
//! cancelled build, an error) is in an unknown state and is closed, which
//! also stops whatever the remote was doing for it (upstream's
//! `MonitorFdHup`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ekabuild_core::{StorePath, UnkeyedValidPathInfo};
use ekabuild_wire::client::{ClientResult, ServeClient, WorkerClient};
use ekabuild_wire::peer::NodeInfo;
use ekabuild_wire::worker::TrustedFlag;
use futures::future::BoxFuture;
use parking_lot::Mutex;
use tokio::io::AsyncWrite;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use super::ssh::{BoxRead, BoxWrite, LinkGuard};

/// Reuse without a health check within this time of the last operation.
const HEALTH_AFTER: Duration = Duration::from_secs(2);

/// A protocol client over a connection.
pub(crate) enum Client {
    Worker(WorkerClient<BoxRead, BoxWrite>),
    Serve(ServeClient<BoxRead, BoxWrite>),
}

/// One open connection to a machine.
pub(crate) struct RemoteConn {
    // Dropped first: closing the streams lets the child exit by itself.
    pub(crate) client: Client,
    pub(crate) link: LinkGuard,
    last_used: Instant,
    /// The remote's `PeerHello` answer on this connection (ekabuildd
    /// remotes with `ekabuild-peer-1`, `docs/m6-design.md` §2.3): which
    /// roles the session holds there, so that a peer session that is not
    /// trusted can still use the CAS operations its roles allow.
    pub(crate) hello: Option<Arc<NodeInfo>>,
}

impl std::fmt::Debug for RemoteConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteConn")
            .field("link", &self.link)
            .finish_non_exhaustive()
    }
}

impl RemoteConn {
    pub(crate) fn new(client: Client, link: LinkGuard) -> Self {
        Self {
            client,
            link,
            last_used: Instant::now(),
            hello: None,
        }
    }

    /// Whether the remote lets this connection act as `role` (`build`,
    /// `serve`): it trusts us, or its `PeerHello` granted the role.
    pub(crate) fn may(&self, role: &str) -> bool {
        match &self.client {
            Client::Worker(c) if c.remote_trusts_us() == Some(TrustedFlag::Trusted) => true,
            Client::Worker(_) => self.hello.as_ref().is_some_and(|h| h.grants(role)),
            Client::Serve(_) => false,
        }
    }

    pub(crate) fn is_broken(&self) -> bool {
        match &self.client {
            Client::Worker(c) => c.is_broken(),
            Client::Serve(c) => c.is_broken(),
        }
    }

    /// The child's stderr so far (for error messages).
    pub(crate) fn stderr(&self) -> String {
        self.link.stderr.text()
    }

    /// `QueryValidPaths` without locking.
    pub(crate) async fn query_valid(
        &mut self,
        paths: &BTreeSet<StorePath>,
        substitute: bool,
    ) -> ClientResult<BTreeSet<StorePath>> {
        match &mut self.client {
            Client::Worker(c) => c.query_valid_paths(paths, substitute).await,
            Client::Serve(c) => c.query_valid_paths(paths, false, substitute).await,
        }
    }

    /// Path infos of the valid paths among `paths`.
    pub(crate) async fn query_infos(
        &mut self,
        paths: &BTreeSet<StorePath>,
    ) -> ClientResult<BTreeMap<StorePath, UnkeyedValidPathInfo>> {
        match &mut self.client {
            Client::Worker(c) => {
                let mut out = BTreeMap::new();
                for p in paths {
                    if let Some(i) = c.query_path_info(p).await? {
                        out.insert(p.clone(), i);
                    }
                }
                Ok(out)
            }
            Client::Serve(c) => c.query_path_infos(paths).await,
        }
    }

    /// `NarFromPath` / `DumpStorePath`.
    pub(crate) async fn nar_from_path<O>(
        &mut self,
        path: &StorePath,
        out: &mut O,
    ) -> ClientResult<u64>
    where
        O: AsyncWrite + Unpin + ?Sized,
    {
        match &mut self.client {
            Client::Worker(c) => c.nar_from_path(path, out).await,
            Client::Serve(c) => c.nar_from_path(path, out).await,
        }
    }

    /// Temp roots for the connection's lifetime: `AddTempRoots` (worker),
    /// or `QueryValidPaths` with `lock` (serve, `nix-store --serve`'s
    /// `addTempRoot` per valid path). Returns the paths that are valid
    /// where that is known (serve); the worker protocol roots any path.
    pub(crate) async fn add_temp_roots(&mut self, paths: &BTreeSet<StorePath>) -> ClientResult<()> {
        if paths.is_empty() {
            return Ok(());
        }
        match &mut self.client {
            Client::Worker(c) => c.add_temp_roots(paths).await,
            Client::Serve(c) => c.query_valid_paths(paths, true, false).await.map(|_| ()),
        }
    }

    /// Whether the connection still answers.
    async fn healthy(&mut self) -> bool {
        if self.is_broken() || self.link.exited() {
            return false;
        }
        if self.last_used.elapsed() < HEALTH_AFTER {
            return true;
        }
        let r = tokio::time::timeout(
            Duration::from_secs(30),
            self.query_valid(&BTreeSet::new(), false),
        )
        .await;
        matches!(r, Ok(Ok(_)))
    }
}

/// Opens a connection.
pub(crate) type Connector<E> =
    Arc<dyn Fn() -> BoxFuture<'static, Result<RemoteConn, E>> + Send + Sync>;

struct PoolInner {
    idle: Mutex<Vec<RemoteConn>>,
    slots: Arc<Semaphore>,
    idle_timeout: Duration,
}

/// Up to `capacity` connections to one machine.
pub(crate) struct Pool<E> {
    inner: Arc<PoolInner>,
    connect: Connector<E>,
}

impl<E> Clone for Pool<E> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            connect: Arc::clone(&self.connect),
        }
    }
}

impl<E> std::fmt::Debug for Pool<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool")
            .field("idle", &self.inner.idle.lock().len())
            .field("free", &self.inner.slots.available_permits())
            .finish()
    }
}

impl<E> Pool<E> {
    pub(crate) fn new(capacity: usize, idle_timeout: Duration, connect: Connector<E>) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                idle: Mutex::new(Vec::new()),
                slots: Arc::new(Semaphore::new(capacity.max(1))),
                idle_timeout,
            }),
            connect,
        }
    }

    /// A connection: an idle healthy one, or a new one.
    pub(crate) async fn get(&self) -> Result<Pooled, E> {
        let permit = Arc::clone(&self.inner.slots)
            .acquire_owned()
            .await
            .unwrap_or_else(|_| unreachable!("pool semaphores are never closed"));
        loop {
            let c = self.inner.idle.lock().pop();
            let Some(mut c) = c else {
                break;
            };
            if c.last_used.elapsed() < self.inner.idle_timeout && c.healthy().await {
                return Ok(Pooled {
                    conn: Some(c),
                    pool: Arc::downgrade(&self.inner),
                    _permit: permit,
                });
            }
        }
        let c = (self.connect)().await?;
        Ok(Pooled {
            conn: Some(c),
            pool: Arc::downgrade(&self.inner),
            _permit: permit,
        })
    }

    /// Close every idle connection (machine removed, tests).
    pub(crate) fn drain_idle(&self) {
        let v = std::mem::take(&mut *self.inner.idle.lock());
        drop(v);
    }

    /// Idle connections.
    pub(crate) fn idle(&self) -> usize {
        self.inner.idle.lock().len()
    }
}

/// A connection taken from a [`Pool`]. Dropping it closes the
/// connection; [`Pooled::release`] returns it.
pub(crate) struct Pooled {
    conn: Option<RemoteConn>,
    pool: Weak<PoolInner>,
    _permit: OwnedSemaphorePermit,
}

impl Pooled {
    /// Return the connection to its pool (if it is not broken).
    pub(crate) fn release(mut self) {
        let Some(mut c) = self.conn.take() else {
            return;
        };
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        if c.is_broken() {
            return;
        }
        c.last_used = Instant::now();
        pool.idle.lock().push(c);
        // Close it once it has idled out, unless reused before.
        let weak = Arc::downgrade(&pool);
        let after = pool.idle_timeout;
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                tokio::time::sleep(after).await;
                if let Some(p) = weak.upgrade() {
                    let expired: Vec<RemoteConn> = {
                        let mut idle = p.idle.lock();
                        let (old, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut *idle)
                            .into_iter()
                            .partition(|c| c.last_used.elapsed() >= p.idle_timeout);
                        *idle = keep;
                        old
                    };
                    drop(expired);
                }
            });
        }
    }
}

impl std::ops::Deref for Pooled {
    type Target = RemoteConn;
    fn deref(&self) -> &RemoteConn {
        self.conn
            .as_ref()
            .unwrap_or_else(|| unreachable!("taken only by release"))
    }
}

impl std::ops::DerefMut for Pooled {
    fn deref_mut(&mut self) -> &mut RemoteConn {
        self.conn
            .as_mut()
            .unwrap_or_else(|| unreachable!("taken only by release"))
    }
}
