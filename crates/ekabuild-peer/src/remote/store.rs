//! A remote store read as a substituter (concern 248): `ssh-ng://`,
//! `ssh://`, `daemon`/`unix://…` and local stores at another root, over
//! the same transports as build machines ([`Endpoint`]) and with the plain
//! protocol clients: `QueryPathInfo`/`NarFromPath` (worker protocol,
//! `nix:src/libstore/remote-store.cc`) or `cmdQueryPathInfos`/
//! `cmdDumpStorePath` (serve protocol, `nix:src/libstore/legacy-ssh-store.cc`).
//!
//! The handshake is upstream's exactly (no ekabuild features, no
//! `PeerHello`), and so is the remote command (no `--option`s): a store
//! used as a substituter is only read. Connections are opened lazily, at
//! most `max-connections` at once (default 1, as `RemoteStoreConfig` and
//! `LegacySSHStoreConfig`), and reused until idle for `idle_timeout`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use ekabuild_config::machines::{Machine, MachineKind, StoreReference};
use ekabuild_core::{DrvOutput, StoreDir, StorePath, UnkeyedRealisation, UnkeyedValidPathInfo};
use ekabuild_wire::client::{ClientError, ServeClient, WorkerClient};
use tokio::io::AsyncWrite;

use super::pool::{Client, Connector, Pool, RemoteConn};
use super::ssh::{Endpoint, EndpointOptions, Protocol};
use super::with_stderr;

/// An error of a [`StoreClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreClientError {
    pub message: String,
    /// The store could not be reached (spawn, connect, handshake).
    pub connect: bool,
}

impl std::fmt::Display for StoreClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StoreClientError {}

/// Timeouts of a [`StoreClient`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreClientSettings {
    /// Spawning the transport and the handshake.
    pub connect_timeout: Duration,
    /// One metadata operation (`QueryPathInfo`, `QueryRealisation`).
    pub op_timeout: Duration,
    /// Idle connections are closed after this.
    pub idle_timeout: Duration,
}

impl Default for StoreClientSettings {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(30),
            op_timeout: Duration::from_secs(300),
            idle_timeout: Duration::from_secs(300),
        }
    }
}

struct Inner {
    uri: String,
    store_dir: StoreDir,
    settings: StoreClientSettings,
    pool: Pool<StoreClientError>,
}

/// Pooled connections to one store.
#[derive(Clone)]
pub struct StoreClient(Arc<Inner>);

impl std::fmt::Debug for StoreClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreClient")
            .field("uri", &self.0.uri)
            .field("pool", &self.0.pool)
            .finish()
    }
}

impl StoreClient {
    /// The client of the store `uri` (a store URI with its parameters:
    /// `remote-store`, `remote-program`, `ssh-key`,
    /// `base64-ssh-public-host-key`, `compress`, `max-connections`, a
    /// local store's `root`/`store`/`real`/…), whose paths are in
    /// `store_dir`. No I/O; call within a Tokio runtime.
    pub fn for_uri(
        uri: &str,
        opts: &EndpointOptions,
        store_dir: StoreDir,
        settings: StoreClientSettings,
    ) -> Result<Self, String> {
        let r = StoreReference::parse(uri).map_err(|e| e.to_string())?;
        let max_connections = match r.params.get("max-connections") {
            Some(v) => v
                .parse::<usize>()
                .map_err(|_| format!("invalid 'max-connections' of store '{uri}'"))?,
            None => 1,
        };
        let m = Machine {
            store_uri: r,
            system_types: BTreeSet::new(),
            ssh_key: None,
            max_jobs: 1,
            speed_factor: 1.0,
            supported_features: BTreeSet::new(),
            mandatory_features: BTreeSet::new(),
            ssh_public_host_key: String::new(),
        };
        match m.kind() {
            None | Some(MachineKind::Peer) => {
                return Err(format!(
                    "substituting from store '{}' is not supported",
                    m.store_uri.render(false)
                ));
            }
            Some(_) => {}
        }
        let endpoint = Endpoint::for_machine(&m, opts)?;
        Ok(Self::new(
            m.store_uri.render(false),
            endpoint,
            store_dir,
            max_connections,
            settings,
        ))
    }

    /// The client of the store at `endpoint`; `uri` is for messages.
    pub fn new(
        uri: String,
        endpoint: Endpoint,
        store_dir: StoreDir,
        max_connections: usize,
        settings: StoreClientSettings,
    ) -> Self {
        let endpoint = Arc::new(endpoint);
        let (u, sd) = (uri.clone(), store_dir.clone());
        let connect: Connector<StoreClientError> = Arc::new(move || {
            let (endpoint, uri, store_dir) = (Arc::clone(&endpoint), u.clone(), sd.clone());
            Box::pin(async move { connect(&endpoint, &uri, &store_dir, settings).await })
        });
        Self(Arc::new(Inner {
            uri,
            store_dir,
            pool: Pool::new(max_connections.max(1), settings.idle_timeout, connect),
            settings,
        }))
    }

    /// The store URI, for messages.
    pub fn uri(&self) -> &str {
        &self.0.uri
    }

    fn op_err(&self, what: &str, e: impl std::fmt::Display, conn: &RemoteConn) -> StoreClientError {
        StoreClientError {
            message: with_stderr(format!("{what} '{}': {e}", self.0.uri), &conn.stderr()),
            connect: false,
        }
    }

    /// `queryPathInfo`: `None` if `path` is not valid there.
    pub async fn query_path_info(
        &self,
        path: &StorePath,
    ) -> Result<Option<UnkeyedValidPathInfo>, StoreClientError> {
        let mut conn = self.0.pool.get().await?;
        let shown = self.0.store_dir.display(path);
        let what = format!("querying info about '{shown}' on");
        let r = tokio::time::timeout(self.0.settings.op_timeout, async {
            match &mut conn.client {
                Client::Worker(c) => c.query_path_info(path).await,
                Client::Serve(c) => {
                    let mut m = c.query_path_infos(&BTreeSet::from([path.clone()])).await?;
                    Ok(m.remove(path))
                }
            }
        })
        .await;
        match r {
            Ok(Ok(i)) => {
                conn.release();
                Ok(i)
            }
            Ok(Err(e)) => {
                let err = self.op_err(&what, &e, &conn);
                if e.is_recoverable() {
                    conn.release();
                }
                Err(err)
            }
            Err(_) => Err(self.op_err(&what, "timed out", &conn)),
        }
    }

    /// `narFromPath`: copy the NAR of `path` (valid there) to `out`.
    /// Returns its size. If `out` fails, the rest of the NAR is still read
    /// and the connection kept.
    pub async fn nar_from_path<O>(
        &self,
        path: &StorePath,
        out: &mut O,
    ) -> Result<u64, StoreClientError>
    where
        O: AsyncWrite + Unpin + Send + ?Sized,
    {
        let mut conn = self.0.pool.get().await?;
        let shown = self.0.store_dir.display(path);
        let r = match &mut conn.client {
            Client::Worker(c) => c.nar_from_path(path, out).await,
            Client::Serve(c) => c.nar_from_path(path, out).await,
        };
        match r {
            Ok(n) => {
                conn.release();
                Ok(n)
            }
            Err(e) => {
                let err = self.op_err(&format!("copying '{shown}' from"), &e, &conn);
                if matches!(e, ClientError::Local(_)) || e.is_recoverable() {
                    conn.release();
                }
                Err(err)
            }
        }
    }

    /// `queryRealisation` (worker protocol with
    /// `realisation-with-path-not-hash`; `None` otherwise, as upstream's
    /// `LegacySSHStore` has none).
    pub async fn query_realisation(
        &self,
        id: &DrvOutput,
    ) -> Result<Option<UnkeyedRealisation>, StoreClientError> {
        let mut conn = self.0.pool.get().await?;
        let what = "querying a build trace entry on";
        let r = tokio::time::timeout(self.0.settings.op_timeout, async {
            match &mut conn.client {
                Client::Worker(c) => c.query_realisation(id).await,
                Client::Serve(_) => Ok(None),
            }
        })
        .await;
        match r {
            Ok(Ok(i)) => {
                conn.release();
                Ok(i)
            }
            Ok(Err(e)) => {
                let err = self.op_err(what, &e, &conn);
                if e.is_recoverable() {
                    conn.release();
                }
                Err(err)
            }
            Err(_) => Err(self.op_err(what, "timed out", &conn)),
        }
    }

    /// Close every idle connection.
    pub fn drain_idle(&self) {
        self.0.pool.drain_idle();
    }

    /// Idle connections (tests).
    pub fn idle_connections(&self) -> usize {
        self.0.pool.idle()
    }
}

/// Open and handshake one connection, as upstream's `RemoteStore` and
/// `LegacySSHStore` do (`cannot open connection to remote store '…'`).
async fn connect(
    endpoint: &Endpoint,
    uri: &str,
    store_dir: &StoreDir,
    settings: StoreClientSettings,
) -> Result<RemoteConn, StoreClientError> {
    let attempt = async {
        let link = endpoint.open().await.map_err(|e| e.to_string())?;
        let super::ssh::Link { r, w, mut guard } = link;
        let client = match endpoint.protocol {
            Protocol::Worker => {
                let cfg = ekabuild_wire::client::WorkerClientConfig::new(store_dir.clone());
                WorkerClient::handshake(r, w, cfg).await.map(Client::Worker)
            }
            Protocol::Serve => {
                let cfg = ekabuild_wire::client::ServeClientConfig::new(store_dir.clone());
                ServeClient::handshake(r, w, cfg).await.map(Client::Serve)
            }
        };
        match client {
            Ok(c) => Ok(RemoteConn::new(c, guard)),
            Err(e) => {
                guard.settle().await;
                Err(with_stderr(e.to_string(), &guard.stderr.text()))
            }
        }
    };
    let fail = |m: String| StoreClientError {
        message: format!("cannot open connection to remote store '{uri}': {m}"),
        connect: true,
    };
    match tokio::time::timeout(settings.connect_timeout, attempt).await {
        Ok(Ok(c)) => Ok(c),
        Ok(Err(m)) => Err(fail(m)),
        Err(_) => Err(fail(format!(
            "no handshake within {} s",
            settings.connect_timeout.as_secs()
        ))),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::remote::ssh::Transport;

    fn opts() -> EndpointOptions {
        EndpointOptions {
            daemon_socket: "/run/test/socket".into(),
            ekabuildd: "/bin/ekabuildd".into(),
            ..EndpointOptions::default()
        }
    }

    fn client(uri: &str) -> Result<StoreClient, String> {
        StoreClient::for_uri(
            uri,
            &opts(),
            StoreDir::new("/nix/store"),
            StoreClientSettings::default(),
        )
    }

    #[tokio::test]
    async fn uris() {
        assert!(client("ssh-ng://localhost").is_ok());
        assert!(client("ssh://user@host?max-connections=3").is_ok());
        assert!(client("daemon").is_ok());
        assert!(client("unix:///run/x").is_ok());
        assert!(client("/some/root?store=/nix/store").is_ok());
        assert!(client("local?root=/r").is_ok());
        assert!(client("auto").is_err());
        assert!(client("ssh://host?max-connections=x").is_err());
        assert!(client("ekabuild://0000").is_err());
    }

    #[tokio::test]
    async fn endpoints() {
        let r = StoreReference::parse("unix:///run/x").unwrap();
        let m = Machine {
            store_uri: r,
            system_types: BTreeSet::new(),
            ssh_key: None,
            max_jobs: 1,
            speed_factor: 1.0,
            supported_features: BTreeSet::new(),
            mandatory_features: BTreeSet::new(),
            ssh_public_host_key: String::new(),
        };
        let e = Endpoint::for_machine(&m, &opts()).unwrap();
        assert_eq!(e.transport, Transport::Unix("/run/x".into()));
        assert_eq!(e.protocol, Protocol::Worker);
    }

    #[tokio::test]
    async fn unreachable_socket_is_a_connect_error() {
        let c = client("unix:///nonexistent/ekabuild-test-socket").unwrap();
        let p = StorePath::from_base_name("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo").unwrap();
        let e = c.query_path_info(&p).await.unwrap_err();
        assert!(e.connect, "{e}");
        assert!(
            e.message
                .starts_with("cannot open connection to remote store 'unix:///nonexistent"),
            "{e}"
        );
    }
}
