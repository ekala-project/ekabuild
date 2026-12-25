//! Startup, the socket acceptor, `--stdio` sessions and shutdown.
//!
//! Upstream: `nix:src/nix/unix/daemon.cc` (`runDaemon`, `daemonLoop`,
//! `forwardStdioConnection`, `processStdioConnection`). Unlike upstream's
//! acceptor, which re-execs a worker per connection, every connection is a
//! task in this process (Decision 22 needs the single scheduler).

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ekabuild_coexist::{NixStateDir, Requested};
use ekabuild_config::{LoadOptions, NixPaths, Trust, load_daemon_config};
use ekabuild_store::{Coexistence, NixCoexist, Store, StoreConfig};
use ekabuild_wire::daemon::{ServeError, ServerConfig, ServerConnection, serve_connection};
use ekabuild_wire::version::FEATURE_EKABUILD_FORCE_UNTRUSTED;
use ekabuild_wire::worker::{WORKER_MAGIC_1, WORKER_MAGIC_2};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::cli::{Args, CoexistenceArg, NIX_VERSION};
use crate::peer;
use crate::session::Session;
use crate::state::Daemon;
use crate::subst::SubstPool;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The `FDNAME=` under which the coexistence fence (Owner mode's exclusive
/// `db/big-lock`) is kept in systemd's fd store, and found again in
/// `LISTEN_FDNAMES` after a restart (Decision 18).
pub(crate) const FENCE_FD_NAME: &str = "ekabuild-fence";

/// The inherited fds (`LISTEN_FDS`), sorted: listening sockets, and the
/// fence fd if systemd's fd store handed one back. Any other fd (e.g. a
/// stale fd store entry) is closed with a warning rather than failing
/// startup.
fn split_activation(
    fds: Vec<ekabuild_sys::ListenFd>,
) -> (
    Vec<(String, std::os::unix::net::UnixListener)>,
    Option<OwnedFd>,
) {
    let mut listeners = Vec::new();
    let mut fence = None;
    for l in fds {
        if l.name == FENCE_FD_NAME {
            if fence.is_none() {
                fence = Some(l.fd);
            } else {
                eprintln!("warning: ignoring a second inherited '{FENCE_FD_NAME}' fd");
            }
            continue;
        }
        let name = l.name.clone();
        match l.into_unix_listener() {
            Ok(u) => listeners.push((name, u)),
            Err(e) => eprintln!("warning: ignoring inherited fd '{name}': {e}"),
        }
    }
    (listeners, fence)
}

/// Runs the daemon until a signal (socket mode) or the end of the session
/// (`--stdio`).
pub(crate) fn run(args: Args) -> Result<(), BoxError> {
    // Before any thread exists (`ekabuild-sys` precondition).
    let (activated, fence_fd) = if args.stdio {
        (Vec::new(), None)
    } else {
        split_activation(ekabuild_sys::listen_fds()?)
    };
    let paths = NixPaths::from_env()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let res = rt.block_on(async move {
        if args.stdio {
            run_stdio(&args, paths).await
        } else {
            run_socket(&args, paths, activated, fence_fd).await
        }
    });
    rt.shutdown_timeout(Duration::from_secs(2));
    res
}

/// Loads the configuration and opens the store.
fn open_daemon(
    args: &Args,
    paths: NixPaths,
    fence_fd: Option<OwnedFd>,
    store_settings: &[(String, String)],
) -> Result<Daemon, BoxError> {
    let adopted = fence_fd.is_some();
    let is_root = rustix::process::geteuid().is_root();
    let mut loaded = load_daemon_config(&paths, LoadOptions::upstream(is_root))?;
    for w in &loaded.warnings {
        eprintln!("warning: {w}");
    }
    // Store URI parameters (`--stdio --store URI?k=v`) override nix.conf.
    for (k, v) in store_settings {
        match loaded.settings.set(k, v) {
            Ok(Some(_)) => {}
            Ok(None) => eprintln!("warning: unknown store setting '{k}'"),
            Err(e) => return Err(format!("store setting '{k}': {e}").into()),
        }
    }
    // A relocated ("chroot") store served with `--stdio --store /root`,
    // typically a remote builder's: `auto` means `isolated`. Nothing else
    // owns that root, and the auto policy, which looks for a C++ daemon to
    // be a guest of, would refuse it (docs/concerns.md).
    let relocated_auto = paths.real_store_dir.is_some() && args.coexistence == CoexistenceArg::Auto;
    let coexist = match args.coexistence {
        CoexistenceArg::Isolated => Coexistence::Isolated,
        _ if relocated_auto => Coexistence::Isolated,
        mode => {
            let requested = match mode {
                CoexistenceArg::Guest => Requested::Guest,
                CoexistenceArg::Owner => Requested::Owner,
                _ => Requested::Auto,
            };
            let mut c = NixCoexist::new(NixStateDir::new(&paths.state_dir), requested)
                .with_store_dir(paths.store_dir.as_str());
            if paths.real_store_dir.is_some() {
                // A relocated ("chroot") store: the system's nix-daemon
                // units serve the system store, not this one; only its own
                // state dir (locks, socket) tells whether C++ Nix uses it.
                c = c.with_detect(ekabuild_coexist::DetectOptions {
                    systemd: false,
                    ..ekabuild_coexist::DetectOptions::default()
                });
            }
            if let Some(fd) = fence_fd {
                c = c.with_fence_fd(fd);
            }
            Coexistence::Nix(c)
        }
    };
    let state = &paths.ekabuild_state_dir;
    let config = StoreConfig::default().with_coexist(coexist);
    // A `--stdio` session waits for the previous one on the same store
    // (several short-lived sessions, e.g. a remote builder's) instead of
    // failing: upstream's local store has no such exclusive lock.
    let waited = std::time::Instant::now();
    let store = loop {
        match Store::open(state, config.clone()) {
            Err(ekabuild_store::StoreError::Locked(_))
                if args.stdio && waited.elapsed() < Duration::from_secs(300) =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            r => break r,
        }
    }
    .map_err(|e| format!("opening the store state in '{}': {e}", state.display()))?;
    for w in store.coexist_warnings() {
        eprintln!("warning: {w:?}");
    }
    keep_fence(&store, adopted);
    // Upstream's `LocalStore` creates `<store>/.links` on open; not in a
    // guest's (C++-owned) store dir.
    if store.mode() != ekabuild_store::StoreMode::Guest {
        let sd = paths
            .real_store_dir
            .as_deref()
            .unwrap_or(std::path::Path::new(paths.store_dir.as_str()));
        if let Err(e) = ekabuild_store::optimise::create_links_dir(sd) {
            eprintln!("warning: creating '{}/.links': {e}", sd.display());
        }
    }
    let tmp = state.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
    let subst = SubstPool::new(&loaded.settings, paths.store_dir.clone());
    cold_hint(&store, &loaded.settings);
    Ok(Daemon::new(store, paths, loaded.settings, tmp, subst))
}

/// At startup: how many paths the cold tier holds, and that they are only
/// restored for clients that substitute from at least one substituter
/// (Decision 31).
fn cold_hint(store: &Store, s: &ekabuild_config::DaemonSettings) {
    if !s.cas_cold_tier {
        return;
    }
    match store.cold_path_count() {
        Ok(0) => {}
        Ok(n) if s.substituters.is_empty() => tracing::info!(
            "the cold tier holds {n} garbage-collected paths; they are restored only for \
             clients with `substitute` and at least one substituter (none is configured)"
        ),
        Ok(n) => tracing::info!("the cold tier holds {n} garbage-collected paths"),
        Err(e) => tracing::warn!("reading the cold tier: {e}"),
    }
}

/// Owner mode: hand the fence fd to systemd's fd store (`FDSTORE=1`,
/// `FDNAME=ekabuild-fence`), so the open file description, and with it the
/// `flock`, outlives this process across restarts and crashes
/// (`FileDescriptorStorePreserve=yes`). Sending it again after adopting it
/// is harmless (systemd drops a duplicate of a stored fd). Otherwise, an
/// adopted fence that is not held any more is removed from the store
/// (`FDSTOREREMOVE=1`), or systemd would keep C++ Nix fenced out.
fn keep_fence(store: &Store, adopted: bool) {
    use std::os::fd::AsFd;
    let (msg, fds) = match store.fence() {
        Some(f) => (
            ekabuild_sys::notify::fd_store_message(FENCE_FD_NAME),
            vec![f.as_fd()],
        ),
        None if adopted => (
            ekabuild_sys::notify::fd_store_remove_message(FENCE_FD_NAME),
            Vec::new(),
        ),
        None => return,
    };
    match ekabuild_sys::notify::notify_with_fds(&msg, &fds) {
        Ok(true) => {}
        // Not under systemd (or no NotifyAccess=): the fence lasts as long
        // as this process.
        Ok(false) => {}
        Err(e) => eprintln!("warning: sending the fence to systemd's fd store: {e}"),
    }
}

async fn open_daemon_async_with(
    args: &Args,
    paths: NixPaths,
    fence_fd: Option<OwnedFd>,
    store_settings: Vec<(String, String)>,
) -> Result<Arc<Daemon>, BoxError> {
    let args = args.clone();
    let daemon = Arc::new(
        tokio::task::spawn_blocking(move || open_daemon(&args, paths, fence_fd, &store_settings))
            .await??,
    );
    // The scheduler and executor, from the daemon's settings.
    let _ = daemon.builds();
    Ok(daemon)
}

// ---------------------------------------------------------------------------
// Socket mode
// ---------------------------------------------------------------------------

/// Binds the daemon socket: parent directory created, stale socket
/// removed, mode 0666 (`serveUnixSocket` with `socketMode = 0666`).
fn bind_socket(path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let l = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(l)
}

async fn run_socket(
    args: &Args,
    mut paths: NixPaths,
    activated: Vec<(String, std::os::unix::net::UnixListener)>,
    fence_fd: Option<OwnedFd>,
) -> Result<(), BoxError> {
    let socket_path = args
        .socket_path
        .clone()
        .unwrap_or_else(|| paths.daemon_socket.clone());
    // `--store /root` (or `local?root=…`): serve that store on the socket,
    // as upstream's `nix-daemon --store` does (the socket stays the
    // daemon's: `NIX_DAEMON_SOCKET_PATH` or the global state dir's).
    let mut store_settings = Vec::new();
    if let Some(uri) = &args.store
        && uri.split('?').next() != Some("auto")
    {
        match parse_stdio_store(uri)? {
            StdioStore::Local { root, params } => {
                store_settings = relocate_local(&mut paths, root, params)?;
            }
            StdioStore::Forward(_) => {
                return Err(
                    format!("a daemon cannot serve the store '{uri}' on its socket").into(),
                );
            }
        }
    }
    let daemon = open_daemon_async_with(args, paths, fence_fd, store_settings).await?;

    let mut owned_socket: Option<PathBuf> = None;
    let std_listeners = if activated.is_empty() {
        let l = bind_socket(&socket_path)
            .map_err(|e| format!("binding '{}': {e}", socket_path.display()))?;
        owned_socket = Some(socket_path.clone());
        vec![l]
    } else {
        activated.into_iter().map(|(_, l)| l).collect()
    };
    let mut tasks = Vec::new();
    for l in std_listeners {
        l.set_nonblocking(true)?;
        let listener = UnixListener::from_std(l)?;
        let daemon = Arc::clone(&daemon);
        let force = args.force_trust;
        tasks.push(tokio::spawn(accept_loop(listener, daemon, force)));
    }
    if let Some(t) = crate::cache_http::start(&daemon).await? {
        tasks.push(t);
    }
    eprintln!(
        "ekabuildd {} (nix {NIX_VERSION}) listening on '{}'",
        env!("CARGO_PKG_VERSION"),
        socket_path.display()
    );

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    // `SIGHUP` re-reads the machines files of `builders` (they are also
    // re-read whenever one changes; `docs/m5-design.md` §7).
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = hup.recv() => {
                if let Some(b) = daemon.builds.get() {
                    b.machines.invalidate();
                }
                eprintln!("ekabuildd: SIGHUP: machines files will be re-read");
            }
        }
    }
    for t in &tasks {
        t.abort();
    }
    if let Some(p) = owned_socket {
        let _ = std::fs::remove_file(p);
    }
    // A CAS compaction in flight stops at its next step; one that does not
    // in time is cut short by the exit, which it survives like a crash.
    stop_compactor(&daemon, true).await;
    Ok(())
}

/// Closes the CAS compactor at exit: with `cancel`, the run in flight is
/// asked to stop early; otherwise it is waited for (`--stdio`: the session
/// asked for it). The wait is bounded either way.
async fn stop_compactor(daemon: &Arc<Daemon>, cancel: bool) {
    let c = Arc::clone(&daemon.compactor);
    let timeout = Duration::from_secs(if cancel { 5 } else { 3600 });
    let done = tokio::task::spawn_blocking(move || c.close(cancel, timeout))
        .await
        .unwrap_or(false);
    if !done {
        eprintln!("warning: exiting with a CAS compaction in flight");
    }
}

async fn accept_loop(listener: UnixListener, daemon: Arc<Daemon>, force: Option<bool>) {
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                eprintln!("error accepting connection: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let daemon = Arc::clone(&daemon);
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, daemon, force).await {
                eprintln!("error processing connection: {e}");
            }
        });
    }
}

/// Decides trust from the peer credentials (`authPeer`).
fn authorize(daemon: &Daemon, stream: &UnixStream) -> Result<bool, BoxError> {
    let cred = peer::peer_cred(stream)?;
    let id = peer::identity(&cred);
    let user = id.user.clone().unwrap_or_else(|| "<unknown>".into());
    let pid = cred
        .pid
        .map_or_else(|| "<unknown>".to_owned(), |p| p.to_string());
    match daemon.settings.authorize(&id) {
        Ok(t) => {
            let trusted = t == Trust::Trusted;
            eprintln!(
                "accepted connection from pid {pid}, user {user}{}",
                if trusted { " (trusted)" } else { "" }
            );
            Ok(trusted)
        }
        Err(e) => Err(e.into()),
    }
}

async fn handle_connection(
    stream: UnixStream,
    daemon: Arc<Daemon>,
    force: Option<bool>,
) -> Result<(), BoxError> {
    let trusted = match force {
        Some(t) => t,
        None => authorize(&daemon, &stream)?,
    };
    let (r, w) = stream.into_split();
    serve(r, w, daemon, trusted).await
}

/// One session (`processConnection`).
async fn serve<R, W>(r: R, w: W, daemon: Arc<Daemon>, trusted: bool) -> Result<(), BoxError>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    let mut config = ServerConfig::new(trusted);
    config.store_dir = daemon.store_dir().clone();
    config.daemon_nix_version = NIX_VERSION.to_owned();
    let conn = match ServerConnection::handshake(r, w, config).await {
        Ok(c) => c,
        // A client that connects and goes away (e.g. a socket probe).
        Err(ServeError::Wire(_)) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let mut session = Session::new(daemon);
    match serve_connection(conn, &mut session).await {
        Ok(()) => Ok(()),
        // Already reported to the client.
        Err(ServeError::Fatal(_) | ServeError::InputStream(_)) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

// ---------------------------------------------------------------------------
// --stdio
// ---------------------------------------------------------------------------

/// What a `--stdio` session serves.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StdioStore {
    /// Forward to this daemon socket: `daemon`, `unix://PATH`, or `auto`
    /// with a live socket (upstream opens a `RemoteStore` and forwards to
    /// it).
    Forward(PathBuf),
    /// Serve the local store ourselves: `local`, `auto` without a daemon,
    /// or a store rooted elsewhere (`/root`, `local?root=/root`, upstream's
    /// "chroot store"), with the URI's query parameters.
    Local {
        root: Option<PathBuf>,
        params: std::collections::BTreeMap<String, String>,
    },
}

/// `%XX` decoding of a URI query component.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(h) = s.get(i + 1..i + 3)
            && let Ok(v) = u8::from_str_radix(h, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse a store URI for `--stdio` (upstream `StoreReference::parse`, for
/// the store types a daemon serves).
fn parse_stdio_store(uri: &str) -> Result<StdioStore, String> {
    let (base, query) = uri.split_once('?').unwrap_or((uri, ""));
    let mut params = std::collections::BTreeMap::new();
    for kv in query.split('&').filter(|kv| !kv.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        params.insert(percent_decode(k), percent_decode(v));
    }
    let local = |root: Option<PathBuf>, mut params: std::collections::BTreeMap<String, String>| {
        let root = root.or_else(|| params.remove("root").map(PathBuf::from));
        Ok(StdioStore::Local { root, params })
    };
    match base {
        "daemon" => Ok(StdioStore::Forward(PathBuf::new())),
        "local" | "" => local(None, params),
        _ if base.starts_with('/') || base.starts_with("./") || base.starts_with("../") => {
            local(Some(PathBuf::from(base)), params)
        }
        _ => match base.strip_prefix("unix://") {
            Some(p) => Ok(StdioStore::Forward(PathBuf::from(p))),
            None => match base.strip_prefix("local://") {
                Some(p) if !p.is_empty() => local(Some(PathBuf::from(p)), params),
                _ => Err(format!(
                    "ekabuildd --stdio does not support the store '{base}' yet"
                )),
            },
        },
    }
}

/// What the `--stdio` session should serve.
async fn stdio_target(args: &Args, paths: &NixPaths) -> Result<StdioStore, BoxError> {
    let uri = args
        .store
        .clone()
        .or_else(|| paths.nix_remote.clone().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "auto".to_owned());
    if uri.split('?').next() == Some("auto") {
        let s = &paths.daemon_socket;
        return Ok(if UnixStream::connect(s).await.is_ok() {
            StdioStore::Forward(s.clone())
        } else {
            StdioStore::Local {
                root: None,
                params: std::collections::BTreeMap::new(),
            }
        });
    }
    match parse_stdio_store(&uri)? {
        StdioStore::Forward(p) if p.as_os_str().is_empty() => {
            Ok(StdioStore::Forward(paths.daemon_socket.clone()))
        }
        other => Ok(other),
    }
}

/// Serve the local store rooted at `root` (if any): relocates `paths` and
/// creates the store's directories. Returns the URI's other parameters,
/// which are store settings (e.g. a remote builder's `system-features`).
fn relocate_local(
    paths: &mut NixPaths,
    root: Option<PathBuf>,
    mut params: std::collections::BTreeMap<String, String>,
) -> Result<Vec<(String, String)>, BoxError> {
    if let Some(root) = root {
        let root = std::path::absolute(&root)?;
        paths.relocate(&root, &params)?;
        for k in ["state", "log", "real", "store"] {
            params.remove(k);
        }
        // As upstream's `LocalStore` constructor.
        for d in [
            paths.real_store_dir.clone().unwrap_or_default(),
            paths.state_dir.clone(),
            paths.log_dir.join("drvs"),
        ] {
            std::fs::create_dir_all(&d).map_err(|e| format!("creating '{}': {e}", d.display()))?;
        }
    }
    Ok(params.into_iter().collect())
}

async fn run_stdio(args: &Args, mut paths: NixPaths) -> Result<(), BoxError> {
    let mut store_settings = Vec::new();
    let target = match stdio_target(args, &paths).await? {
        StdioStore::Forward(socket) => Some(socket),
        StdioStore::Local { root, params } => {
            store_settings = relocate_local(&mut paths, root, params)?;
            None
        }
    };
    if let Some(socket) = target {
        // `--process-ops` without `--force-untrusted` gives the same
        // observable trust as forwarding; see docs/concerns.md.
        let untrusted = args.force_trust == Some(false);
        return forward_stdio(&socket, untrusted).await;
    }
    let daemon = open_daemon_async_with(args, paths, None, store_settings).await?;
    // Nobody to authenticate on a pipe: trusted unless forced
    // (`processStdioConnection(store, forceTrustClientOpt.value_or(Trusted))`).
    let trusted = args.force_trust.unwrap_or(true);
    let res = serve(
        tokio::io::stdin(),
        tokio::io::stdout(),
        Arc::clone(&daemon),
        trusted,
    )
    .await;
    // The session's reply is out; finish the compaction it asked for.
    stop_compactor(&daemon, false).await;
    res
}

async fn read_u64(r: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    r.read_u64_le().await
}

async fn read_string(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let n = read_u64(r).await?;
    if n > 1 << 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "string too long",
        ));
    }
    let len = usize::try_from(n).map_err(io::Error::other)?;
    let padded = len.div_ceil(8) * 8;
    let mut buf = vec![0u8; padded];
    r.read_exact(&mut buf).await?;
    buf.truncate(len);
    Ok(buf)
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s);
    out.resize(out.len().div_ceil(8) * 8, 0);
}

/// `forwardStdioConnection`: ferries bytes between stdio and the daemon
/// socket until standard input closes. With `untrusted`, the client's
/// feature list (≥ 1.38) gains [`FEATURE_EKABUILD_FORCE_UNTRUSTED`] so the
/// daemon distrusts the session, in place of upstream's in-process proxy.
async fn forward_stdio(socket: &Path, untrusted: bool) -> Result<(), BoxError> {
    let sock = UnixStream::connect(socket)
        .await
        .map_err(|e| format!("cannot connect to daemon at '{}': {e}", socket.display()))?;
    let (mut from, mut to) = sock.into_split();
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    if untrusted {
        let magic = read_u64(&mut stdin).await?;
        let client_version = read_u64(&mut stdin).await?;
        let mut out = Vec::new();
        out.extend_from_slice(&magic.to_le_bytes());
        out.extend_from_slice(&client_version.to_le_bytes());
        to.write_all(&out).await?;
        if magic != WORKER_MAGIC_1 {
            return Err("protocol mismatch".into());
        }
        let magic2 = read_u64(&mut from).await?;
        let daemon_version = read_u64(&mut from).await?;
        let mut back = Vec::new();
        back.extend_from_slice(&magic2.to_le_bytes());
        back.extend_from_slice(&daemon_version.to_le_bytes());
        stdout.write_all(&back).await?;
        stdout.flush().await?;
        if magic2 != WORKER_MAGIC_2 {
            return Err("protocol mismatch".into());
        }
        let negotiated = client_version.min(daemon_version);
        if negotiated < 0x126 {
            return Err(
                "--force-untrusted with a daemon store needs protocol 1.38 or newer".into(),
            );
        }
        let n = read_u64(&mut stdin).await?;
        if n > 1024 {
            return Err("too many protocol features".into());
        }
        let mut features = Vec::new();
        for _ in 0..n {
            features.push(read_string(&mut stdin).await?);
        }
        features.push(FEATURE_EKABUILD_FORCE_UNTRUSTED.as_bytes().to_vec());
        let mut out = Vec::new();
        out.extend_from_slice(&(features.len() as u64).to_le_bytes());
        for f in &features {
            put_string(&mut out, f);
        }
        to.write_all(&out).await?;
    }

    let down = async {
        let n = tokio::io::copy(&mut from, &mut stdout).await;
        let _ = stdout.flush().await;
        n
    };
    let up = tokio::io::copy(&mut stdin, &mut to);
    tokio::select! {
        r = up => { r?; }
        r = down => {
            r?;
            return Err("unexpected EOF from daemon socket".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn stdio_store_uris() {
        let local = |root: Option<&str>, kv: &[(&str, &str)]| StdioStore::Local {
            root: root.map(PathBuf::from),
            params: kv
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        };
        assert_eq!(parse_stdio_store("local").unwrap(), local(None, &[]));
        assert_eq!(
            parse_stdio_store("/tmp/remote?system-features=foo%20bar baz").unwrap(),
            local(Some("/tmp/remote"), &[("system-features", "foo bar baz")])
        );
        assert_eq!(
            parse_stdio_store("local?root=/r&store=/s").unwrap(),
            local(Some("/r"), &[("store", "/s")])
        );
        assert_eq!(
            parse_stdio_store("local:///r").unwrap(),
            local(Some("/r"), &[])
        );
        assert_eq!(
            parse_stdio_store("unix:///x/sock").unwrap(),
            StdioStore::Forward("/x/sock".into())
        );
        assert_eq!(
            parse_stdio_store("daemon").unwrap(),
            StdioStore::Forward(PathBuf::new())
        );
        assert!(parse_stdio_store("s3://bucket").is_err());
        assert_eq!(percent_decode("a%3Fb%2"), "a?b%2");
    }

    /// A stored fence fd (or any other non-socket fd) among the inherited
    /// ones no longer stops the daemon (concern 56).
    #[test]
    fn inherited_fds_are_sorted() {
        let dir = tempfile::tempdir().unwrap();
        let sock = std::os::unix::net::UnixListener::bind(dir.path().join("s")).unwrap();
        let fence = tempfile::tempfile().unwrap();
        let other = tempfile::tempfile().unwrap();
        let fds = vec![
            ekabuild_sys::ListenFd {
                fd: OwnedFd::from(sock),
                name: "nix-daemon.socket".into(),
            },
            ekabuild_sys::ListenFd {
                fd: OwnedFd::from(fence),
                name: FENCE_FD_NAME.into(),
            },
            ekabuild_sys::ListenFd {
                fd: OwnedFd::from(other),
                name: "stale".into(),
            },
        ];
        let (listeners, fence) = split_activation(fds);
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0].0, "nix-daemon.socket");
        assert!(fence.is_some());
    }
}
