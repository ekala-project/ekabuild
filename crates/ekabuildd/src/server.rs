//! Startup, the socket acceptor, `--stdio` sessions and shutdown.
//!
//! Upstream: `nix:src/nix/unix/daemon.cc` (`runDaemon`, `daemonLoop`,
//! `forwardStdioConnection`, `processStdioConnection`). Unlike upstream's
//! acceptor, which re-execs a worker per connection, every connection is a
//! task in this process (Decision 22 needs the single scheduler).

use std::io;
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

/// Runs the daemon until a signal (socket mode) or the end of the session
/// (`--stdio`).
pub(crate) fn run(args: Args) -> Result<(), BoxError> {
    // Before any thread exists (`ekabuild-sys` precondition).
    let activated = if args.stdio {
        Vec::new()
    } else {
        ekabuild_sys::listen_unix_listeners()?
    };
    let paths = NixPaths::from_env()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let res = rt.block_on(async move {
        if args.stdio {
            run_stdio(&args, paths).await
        } else {
            run_socket(&args, paths, activated).await
        }
    });
    rt.shutdown_timeout(Duration::from_secs(2));
    res
}

/// Loads the configuration and opens the store.
fn open_daemon(args: &Args, paths: NixPaths) -> Result<Daemon, BoxError> {
    let is_root = rustix::process::geteuid().is_root();
    let loaded = load_daemon_config(&paths, LoadOptions::upstream(is_root))?;
    for w in &loaded.warnings {
        eprintln!("warning: {w}");
    }
    let coexist = match args.coexistence {
        CoexistenceArg::Isolated => Coexistence::Isolated,
        mode => {
            let requested = match mode {
                CoexistenceArg::Guest => Requested::Guest,
                CoexistenceArg::Owner => Requested::Owner,
                _ => Requested::Auto,
            };
            Coexistence::Nix(
                NixCoexist::new(NixStateDir::new(&paths.state_dir), requested)
                    .with_store_dir(paths.store_dir.as_str()),
            )
        }
    };
    let state = &paths.ekabuild_state_dir;
    let store = Store::open(state, StoreConfig::default().with_coexist(coexist))
        .map_err(|e| format!("opening the store state in '{}': {e}", state.display()))?;
    for w in store.coexist_warnings() {
        eprintln!("warning: {w:?}");
    }
    let tmp = state.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
    let subst = SubstPool::new(&loaded.settings, paths.store_dir.clone());
    Ok(Daemon::new(store, paths, loaded.settings, tmp, subst))
}

async fn open_daemon_async(args: &Args, paths: NixPaths) -> Result<Arc<Daemon>, BoxError> {
    let args = args.clone();
    let daemon = Arc::new(tokio::task::spawn_blocking(move || open_daemon(&args, paths)).await??);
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
    paths: NixPaths,
    activated: Vec<(String, std::os::unix::net::UnixListener)>,
) -> Result<(), BoxError> {
    let socket_path = args
        .socket_path
        .clone()
        .unwrap_or_else(|| paths.daemon_socket.clone());
    let daemon = open_daemon_async(args, paths).await?;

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
    eprintln!(
        "ekabuildd {} (nix {NIX_VERSION}) listening on '{}'",
        env!("CARGO_PKG_VERSION"),
        socket_path.display()
    );

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    for t in &tasks {
        t.abort();
    }
    if let Some(p) = owned_socket {
        let _ = std::fs::remove_file(p);
    }
    Ok(())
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

/// The daemon socket the `--stdio` session should be forwarded to, if the
/// store is a daemon: `daemon`, `unix://PATH`, or `auto` with a live
/// socket (upstream opens a `RemoteStore` and forwards to it).
async fn stdio_target(args: &Args, paths: &NixPaths) -> Result<Option<PathBuf>, BoxError> {
    let uri = args
        .store
        .clone()
        .or_else(|| paths.nix_remote.clone().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "auto".to_owned());
    let uri = uri.split('?').next().unwrap_or_default().to_owned();
    if uri == "daemon" {
        return Ok(Some(paths.daemon_socket.clone()));
    }
    if let Some(p) = uri.strip_prefix("unix://") {
        return Ok(Some(PathBuf::from(p)));
    }
    if uri == "auto" {
        let s = &paths.daemon_socket;
        return Ok(UnixStream::connect(s).await.is_ok().then(|| s.clone()));
    }
    if uri == "local" {
        return Ok(None);
    }
    Err(format!("ekabuildd --stdio does not support the store '{uri}' yet").into())
}

async fn run_stdio(args: &Args, paths: NixPaths) -> Result<(), BoxError> {
    if let Some(socket) = stdio_target(args, &paths).await? {
        // `--process-ops` without `--force-untrusted` gives the same
        // observable trust as forwarding; see docs/concerns.md.
        let untrusted = args.force_trust == Some(false);
        return forward_stdio(&socket, untrusted).await;
    }
    let daemon = open_daemon_async(args, paths).await?;
    // Nobody to authenticate on a pipe: trusted unless forced
    // (`processStdioConnection(store, forceTrustClientOpt.value_or(Trusted))`).
    let trusted = args.force_trust.unwrap_or(true);
    serve(tokio::io::stdin(), tokio::io::stdout(), daemon, trusted).await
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
