//! Stores used as substituters (concern 248): the daemon's
//! [`StoreConnector`] for `ekabuild-subst`, over `ekabuild-peer`'s
//! transports and protocol clients ([`StoreClient`]).
//!
//! Upstream substitutes from any store
//! (`nix:src/libstore/build/store-object-substitution-goal.cc`:
//! `queryPathInfo`, then `copyStorePath`'s `narFromPath`); the transports
//! are the build machines' (`ssh-ng://` and `ssh://` through `ssh`, or run
//! locally for `localhost`; `daemon` and `unix://` on the socket; a local
//! store at another root through a child `ekabuildd --stdio --store …`).
//!
//! A substituter that is this daemon itself (`daemon`, or `unix://` on its
//! socket) is harmless: a path being substituted is not valid yet, so
//! `QueryPathInfo` says so and nothing waits on itself, as with upstream's
//! daemon connecting to its own socket.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use ekabuild_core::{DrvOutput, StoreDir, StorePath, UnkeyedRealisation, UnkeyedValidPathInfo};
use ekabuild_peer::remote::{
    EndpointOptions, SshOptions, StoreClient, StoreClientError, StoreClientSettings,
};
use ekabuild_subst::{StoreConnector, StoreSource, StoreSourceError};
use futures::future::BoxFuture;
use parking_lot::Mutex;
use tokio::io::AsyncReadExt as _;
use tokio::sync::mpsc;

/// Chunks of a NAR passed to the download pipeline.
const NAR_CHUNK: usize = 256 * 1024;

/// The daemon's [`StoreConnector`]: one [`StoreClient`] (and so one
/// connection pool) per store URI and store dir, shared by every
/// substituter naming it.
#[derive(Debug)]
pub(crate) struct DaemonStores {
    endpoint: EndpointOptions,
    settings: StoreClientSettings,
    /// Whether the daemon socket serves the default local store (not when
    /// this daemon serves a relocated store on it).
    local_socket: bool,
    clients: Mutex<HashMap<(String, String), Arc<dyn StoreSource>>>,
}

impl DaemonStores {
    /// Connector with the daemon's ssh state under `state_dir` (shared
    /// with build machines, so one ssh session serves both), `$NIX_SSHOPTS`,
    /// and `daemon_socket` for the `daemon` store.
    pub(crate) fn new(state_dir: &Path, daemon_socket: &Path, local_socket: bool) -> Self {
        let mut ssh = SshOptions {
            state_dir: state_dir.join("ssh"),
            ..SshOptions::default()
        };
        if let Some(o) = std::env::var_os("NIX_SSHOPTS") {
            ssh.extra_args = SshOptions::split_nix_sshopts(&o.to_string_lossy());
        }
        Self {
            endpoint: EndpointOptions {
                ssh,
                ekabuildd: std::env::current_exe()
                    .unwrap_or_else(|_| std::path::PathBuf::from("ekabuildd")),
                daemon_socket: daemon_socket.to_path_buf(),
                // Upstream's command exactly: a substituter is only read.
                remote_options: Vec::new(),
                env: Vec::new(),
                iroh: None,
            },
            settings: StoreClientSettings::default(),
            local_socket,
            clients: Mutex::new(HashMap::new()),
        }
    }
}

impl DaemonStores {
    /// The default local store (`local`, no `root`/`state`/`real`/`store`)
    /// is read through the daemon serving it, when its socket exists: the
    /// same store as upstream's in-process `LocalStore`, without a second
    /// `ekabuildd` opening a store a running daemon holds (which would wait
    /// for its lock). `None`: open `uri` as given.
    fn local_via_daemon(&self, uri: &str) -> Option<String> {
        use ekabuild_config::machines::{StoreReference, StoreVariant};
        let r = StoreReference::parse(uri).ok()?;
        let plain = match &r.variant {
            StoreVariant::Local => true,
            StoreVariant::Specified { scheme, authority } => {
                scheme == "local" && authority.is_empty()
            }
            _ => false,
        };
        let relocated = ["root", "state", "real", "store"]
            .iter()
            .any(|k| r.params.contains_key(*k));
        let socket = &self.endpoint.daemon_socket;
        (self.local_socket && plain && !relocated && socket.exists())
            .then(|| format!("unix://{}", socket.display()))
    }
}

impl StoreConnector for DaemonStores {
    fn open(&self, uri: &str, store_dir: &StoreDir) -> Result<Arc<dyn StoreSource>, String> {
        let key = (uri.to_owned(), store_dir.as_str().to_owned());
        let mut clients = self.clients.lock();
        if let Some(s) = clients.get(&key) {
            return Ok(s.clone());
        }
        // The default store through its daemon (under ekabuild, the C++
        // database may be stale: an `isolated` daemon keeps its own), else
        // a C++ Nix database (upstream's in-process `LocalStore`), else a
        // child `ekabuildd --stdio`.
        let target = self.local_via_daemon(uri);
        if target.is_none()
            && let Some(local) = nix_local(uri, store_dir)
        {
            let s: Arc<dyn StoreSource> = Arc::new(local);
            clients.insert(key, s.clone());
            return Ok(s);
        }
        let client = StoreClient::for_uri(
            target.as_deref().unwrap_or(uri),
            &self.endpoint,
            store_dir.clone(),
            self.settings,
        )?;
        let s = Arc::new(Source(client));
        clients.insert(key, s.clone());
        Ok(s)
    }
}

/// A local store (`local`, `local?root=…`, `/root`) whose C++ Nix database
/// exists (`<state>/db/db.sqlite`): read in-process, read-only, as
/// upstream's `LocalStore` would (its paths, and NARs dumped from
/// `<real store dir>`, `nix:src/libstore/local-fs-store.cc` `narFromPath`).
/// `None`: not such a store (an ekabuild root without a C++ database is
/// served by a child `ekabuildd --stdio --store …`).
fn nix_local(uri: &str, store_dir: &StoreDir) -> Option<NixLocal> {
    use ekabuild_config::machines::{StoreReference, StoreVariant};
    let r = StoreReference::parse(uri).ok()?;
    let root = match &r.variant {
        StoreVariant::Local => None,
        StoreVariant::Specified { scheme, authority } if scheme == "local" => {
            // `?root=` wins over the path; empty means none
            // (`nix:src/libstore/local-fs-store.cc`).
            match r.params.get("root") {
                Some(root) => Some(root)
                    .filter(|r| !r.is_empty())
                    .map(std::path::PathBuf::from),
                None => Some(authority)
                    .filter(|a| !a.is_empty())
                    .map(std::path::PathBuf::from),
            }
        }
        _ => return None,
    };
    let mut paths = ekabuild_config::NixPaths::from_env().ok()?;
    match root {
        Some(root) => paths.relocate(&root, &r.params).ok()?,
        None if ["state", "real", "store"]
            .iter()
            .any(|k| r.params.contains_key(*k)) =>
        {
            return None;
        }
        None => {}
    }
    let db = paths.state_dir.join("db/db.sqlite");
    if !db.is_file() {
        return None;
    }
    // `realStoreDir`: `<root>/nix/store` (or `?real=`) when relocated.
    let real = paths
        .real_store_dir
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from(store_dir.as_str()));
    Some(NixLocal {
        uri: r.render(false),
        db,
        store_dir: store_dir.clone(),
        real,
        conn: tokio::sync::Mutex::new(None),
    })
}

/// A C++ Nix local store read in-process ([`nix_local`]).
#[derive(Debug)]
struct NixLocal {
    uri: String,
    db: std::path::PathBuf,
    store_dir: StoreDir,
    real: std::path::PathBuf,
    /// Opened on first use, then kept.
    conn: tokio::sync::Mutex<Option<Arc<parking_lot::Mutex<ekabuild_db::nixdb::NixDb>>>>,
}

impl NixLocal {
    async fn db(
        &self,
    ) -> Result<Arc<parking_lot::Mutex<ekabuild_db::nixdb::NixDb>>, StoreSourceError> {
        let mut c = self.conn.lock().await;
        if let Some(db) = &*c {
            return Ok(db.clone());
        }
        let (path, sd) = (self.db.clone(), self.store_dir.clone());
        let db = tokio::task::spawn_blocking(move || {
            ekabuild_db::nixdb::NixDb::open(
                &path,
                ekabuild_db::nixdb::NixDbOptions {
                    store_dir: sd,
                    ..Default::default()
                },
            )
        })
        .await
        .map_err(|e| StoreSourceError::connect(e.to_string()))?
        .map_err(|e| {
            StoreSourceError::connect(format!(
                "cannot open the database of store '{}': {e}",
                self.uri
            ))
        })?;
        let db = Arc::new(parking_lot::Mutex::new(db));
        *c = Some(db.clone());
        Ok(db)
    }
}

impl StoreSource for NixLocal {
    fn query_path_info<'a>(
        &'a self,
        path: &'a StorePath,
    ) -> BoxFuture<'a, Result<Option<UnkeyedValidPathInfo>, StoreSourceError>> {
        Box::pin(async move {
            let db = self.db().await?;
            let p = path.clone();
            let rows = tokio::task::spawn_blocking(move || db.lock().paths_by_name(&[p]))
                .await
                .map_err(|e| StoreSourceError::op(e.to_string()))?
                .map_err(|e| StoreSourceError::op(format!("querying store '{}': {e}", self.uri)))?;
            Ok(rows.into_iter().next().map(|r| r.info.info))
        })
    }

    fn nar_from_path<'a>(
        &'a self,
        path: &'a StorePath,
        tx: &'a mpsc::Sender<io::Result<Bytes>>,
    ) -> BoxFuture<'a, Result<u64, StoreSourceError>> {
        Box::pin(async move {
            let file = self.real.join(path.to_string());
            let tx = tx.clone();
            tokio::task::spawn_blocking(move || {
                let w = std::io::BufWriter::with_capacity(NAR_CHUNK, ChanWriter { tx, total: 0 });
                let w = ekabuild_nar::dump_path(&file, w).map_err(|e| e.to_string())?;
                let w = w.into_inner().map_err(|e| e.error().to_string())?;
                Ok::<u64, String>(w.total)
            })
            .await
            .map_err(|e| StoreSourceError::op(e.to_string()))?
            .map_err(|e| StoreSourceError::op(format!("dumping from store '{}': {e}", self.uri)))
        })
    }
}

/// A blocking `Write` into the download channel.
struct ChanWriter {
    tx: mpsc::Sender<io::Result<Bytes>>,
    total: u64,
}

impl std::io::Write for ChanWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tx
            .blocking_send(Ok(Bytes::copy_from_slice(buf)))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        self.total += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One store as a [`StoreSource`].
#[derive(Debug)]
struct Source(StoreClient);

fn source_err(e: StoreClientError) -> StoreSourceError {
    StoreSourceError {
        message: e.message,
        connect: e.connect,
    }
}

impl StoreSource for Source {
    fn query_path_info<'a>(
        &'a self,
        path: &'a StorePath,
    ) -> BoxFuture<'a, Result<Option<UnkeyedValidPathInfo>, StoreSourceError>> {
        Box::pin(async move { self.0.query_path_info(path).await.map_err(source_err) })
    }

    fn nar_from_path<'a>(
        &'a self,
        path: &'a StorePath,
        tx: &'a mpsc::Sender<io::Result<Bytes>>,
    ) -> BoxFuture<'a, Result<u64, StoreSourceError>> {
        Box::pin(async move {
            // The client writes into a pipe; its other end feeds `tx`.
            let (mut w, mut r) = tokio::io::duplex(NAR_CHUNK);
            let copy = async {
                let res = self.0.nar_from_path(path, &mut w).await;
                drop(w);
                res
            };
            // Owns the read end: dropping it when `tx` is closed makes the
            // client's writes fail, so it drains the rest of the NAR.
            let pump = async move {
                loop {
                    let mut buf = vec![0u8; NAR_CHUNK];
                    match r.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.truncate(n);
                            if tx.send(Ok(Bytes::from(buf))).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            };
            let (res, ()) = tokio::join!(copy, pump);
            res.map_err(source_err)
        })
    }

    fn query_realisation<'a>(
        &'a self,
        id: &'a DrvOutput,
    ) -> BoxFuture<'a, Result<Option<UnkeyedRealisation>, StoreSourceError>> {
        Box::pin(async move { self.0.query_realisation(id).await.map_err(source_err) })
    }
}
